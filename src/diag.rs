//! Read client of the vynil instances diagnostic API (issue vynil-org/vynil-core#70).
//!
//! Design principle: **the host provides the identity, the script queries**. The kernel is built on
//! a [`kube::Client`] the HOST hands over — no fallback to `Client::try_default`, no provider, no
//! identity read, replaced or added: the request goes out with the client as it is. Authentication
//! stays entirely with kube (token rotation, exec, OIDC refresh).
//!
//! The transport is `kube::Client::send` (raw request: the aggregated API is not a CRD, a typed
//! [`kube::Api`] makes no sense) — NOT the shared `crate::query_client` kernel (not compiled under
//! this feature): same principles (byte ceiling, streamed reads, typed errors with stable codes,
//! `truncated`), no shared code.
//!
//! The script face (`crate::diag::diag_module`, compiled under `diag` AND `rhai` only)
//! registers ONE function, `get_item(kind, namespace, name, item)`, over a host-built
//! [`crate::diag::DiagClient`] bridged by [`crate::rt::block_on`]: the script never sees a
//! client, a token, a URL, a [`crate::diag::DiagConfig`] nor a [`kube::Config`] (`diag.sdd`,
//! `Must` « Exposer à la face script » and `Must not`). An error is a script failure carrying
//! the `Display` of a [`crate::diag::DiagError`], codes included. The double
//! (`crate::diag_mock`) shares the same registration shape: same name, same local validations,
//! same output forms, no network. The Rust kernel keeps no Rhai type in any of its signatures;
//! only the script face needs them, so a consumer without a scripting engine compiles the
//! kernel of `diag` alone.

use std::{fmt, time::Duration};

use http_body_util::BodyExt;

/// Which end of an overflowing body the client keeps (`diag.sdd`, `Must` « Garder »).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    /// Keep the END of the stream (default): the last lines of a log, the common case. Requires
    /// reading the whole stream, memory bounded by a sliding window of at most twice `DiagConfig::max_bytes`.
    End,
    /// Keep the START: the reading stops at the ceiling.
    Start,
}

/// Host-side configuration of a [`DiagClient`]. Scripts never read or write any of it.
#[derive(Clone, Debug)]
pub struct DiagConfig {
    /// Maximum number of response bytes the client KEEPS — always-active ceiling, never an
    /// implicit « unlimited »: the [`Default`] is a safe finite value, the host raises or lowers
    /// it. `body` never exceeds it, and a ceiling hit renders `truncated: true`, never a silent
    /// truncation.
    pub max_bytes: usize,
    /// Global deadline covering the WHOLE exchange (send + body read), applied with
    /// [`tokio::time::timeout`]; its elapse is [`DiagError::Timeout`].
    pub timeout: Duration,
    /// Which end of an overflowing `Text` body is kept ([`Keep::End`] by default). For `Json` and
    /// `Yaml` the START is always kept, whatever this says.
    pub keep: Keep,
}

impl Default for DiagConfig {
    fn default() -> Self {
        Self {
            max_bytes: 1024 * 1024,
            timeout: Duration::from_secs(30),
            keep: Keep::End,
        }
    }
}

/// Content type of a diagnostic body (`diag.sdd`, `Exposes`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContentType {
    /// `application/json`.
    Json,
    /// `application/yaml`.
    Yaml,
    /// `text/plain`.
    Text,
}

impl ContentType {
    /// The wire form: `"application/json"`, `"application/yaml"` or `"text/plain"`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Yaml => "application/yaml",
            Self::Text => "text/plain",
        }
    }
}

/// Redaction counts of the `X-Diag-Redactions` response header, when well-formed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Redactions {
    /// Number of distinct redacted values.
    pub distinct: usize,
    /// Total number of redacted occurrences.
    pub occurrences: usize,
}

/// One diagnostic item read (`diag.sdd`, `Exposes`).
#[derive(Clone, Debug)]
pub struct DiagResponse {
    /// Raw body bytes, never more than [`DiagConfig::max_bytes`]; for a cut `Text` body the cut
    /// falls on a UTF-8 character boundary.
    pub body: Vec<u8>,
    /// Content type the server declared.
    pub content_type: ContentType,
    /// [`Redactions`] of the `X-Diag-Redactions` header, [`None`] when the header is absent or
    /// malformed — never an error, never a partial value.
    pub redactions: Option<Redactions>,
    /// `true` when the ceiling cut the stream — never rendered without this flag set.
    pub truncated: bool,
    /// Structured view of the body: `Some` for `Json` and `Yaml` read WHOLE (`Yaml` converted by
    /// [`crate::yaml::yaml_str_to_json`]), [`None`] for `Text`, for a truncated body and for an
    /// empty one — a cut or empty document is not a value.
    pub data: Option<serde_json::Value>,
}

/// A diagnostic server error code (`DIAG-001` to `DIAG-007`, `DIAG-500`), discrimable by
/// matching, never by comparing strings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerCode {
    /// `DIAG-001` — access denied.
    Denied,
    /// `DIAG-002` — instance not found.
    InstanceNotFound,
    /// `DIAG-003` — invalid name.
    InvalidName,
    /// `DIAG-004` — unknown kind.
    UnknownKind,
    /// `DIAG-005` — unknown item.
    UnknownItem,
    /// `DIAG-006` — authentication required.
    AuthRequired,
    /// `DIAG-007` — packages disabled.
    PackagesDisabled,
    /// `DIAG-500` — server internal error.
    Internal,
}

impl ServerCode {
    /// The literal wire code of the variant.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "DIAG-001",
            Self::InstanceNotFound => "DIAG-002",
            Self::InvalidName => "DIAG-003",
            Self::UnknownKind => "DIAG-004",
            Self::UnknownItem => "DIAG-005",
            Self::AuthRequired => "DIAG-006",
            Self::PackagesDisabled => "DIAG-007",
            Self::Internal => "DIAG-500",
        }
    }

    /// The server code of a wire code, [`None`] when the code is outside the known list.
    fn from_code(code: &str) -> Option<Self> {
        match code {
            "DIAG-001" => Some(Self::Denied),
            "DIAG-002" => Some(Self::InstanceNotFound),
            "DIAG-003" => Some(Self::InvalidName),
            "DIAG-004" => Some(Self::UnknownKind),
            "DIAG-005" => Some(Self::UnknownItem),
            "DIAG-006" => Some(Self::AuthRequired),
            "DIAG-007" => Some(Self::PackagesDisabled),
            "DIAG-500" => Some(Self::Internal),
            _ => None,
        }
    }
}

impl fmt::Display for ServerCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed failure of a diagnostic read, wrapped in [`crate::Error::Diag`].
///
/// The server's errors ([`Self::Server`]) are separated from the ones raised BEFORE the server,
/// without comparing strings: the codes `DIAGC-001` to `DIAGC-006` are distinct by construction
/// from the server's `DIAG-…`. No Display ever embeds the Display of a [`kube::Error`] (it can carry
/// the URL), and with a client built by `kube` none embeds a token or a credential-bearing URL. The
/// `tower` layers a host writes itself are responsible for the text of their own errors.
#[derive(thiserror::Error, Clone, Debug)]
#[non_exhaustive]
pub enum DiagError {
    /// A non-2xx response whose body is a JSON `{code, message}` with a known `DIAG-…` code: an
    /// error OF THE DIAGNOSTIC SERVER, its code, status and message preserved.
    #[error("{code}: {message}")]
    Server {
        /// The server code, preserved.
        code: ServerCode,
        /// The HTTP status, preserved.
        status: u16,
        /// The server message, preserved.
        message: String,
    },
    /// Local refusal BEFORE any request (`DIAGC-001`).
    #[error("DIAGC-001 invalid input: {0}")]
    InvalidInput(String),
    /// `401` or `403` of the kube-apiserver without a recognized `{code, message}` body: token
    /// refused or no right on the aggregated API (`DIAGC-002`). Only the `message` field of a
    /// Kubernetes `Status` object is relayed, bounded to 512 characters.
    #[error("DIAGC-002 unauthorized (HTTP {status}): {message}")]
    Unauthorized {
        /// The HTTP status.
        status: u16,
        /// The `Status` message, bounded to 512 characters; empty when the body is not a `Status`.
        message: String,
    },
    /// `503`, or a `404` without a recognized body: aggregated API unavailable or not registered
    /// (`DIAGC-003`). Same `Status`-message relay as [`Self::Unauthorized`].
    #[error("DIAGC-003 diagnostic API unavailable (HTTP {status}): {message}")]
    Unavailable {
        /// The HTTP status.
        status: u16,
        /// The `Status` message, bounded to 512 characters; empty when the body is not a `Status`.
        message: String,
    },
    /// The source could not be reached — connection refused, DNS, TLS, closed channel
    /// (`DIAGC-004`). The Display of a [`kube::Error`] is never reproduced (it can embed the
    /// URL): `cause` is the Display of the DEEPEST source of its `source()` chain, bounded to
    /// 512 characters, or one of the fixed labels `unreachable_cause` computes (`authentication
    /// failed`, `details withheld`, `transport error`).
    #[error("DIAGC-004 diagnostic source unreachable: {cause}")]
    Unreachable {
        /// The cause of the unreachable source: the Display of the deepest source of the
        /// transport error's chain, bounded to 512 characters on a char boundary — or a fixed
        /// label. Never the Display of a [`kube::Error`] itself.
        cause: String,
    },
    /// The global deadline elapsed, during send or body read (`DIAGC-005`).
    #[error("DIAGC-005 diagnostic request timed out")]
    Timeout,
    /// A response of unexpected shape: status, content type or body (`DIAGC-006`). Never a
    /// panic.
    #[error("DIAGC-006 unexpected response: {message}")]
    BadResponse {
        /// The HTTP status: [`Some`] as soon as a response was received (2xx included),
        /// [`None`] otherwise (issue #81).
        status: Option<u16>,
        /// What was unexpected about the response.
        message: String,
    },
}

/// Maximum number of bytes read from a non-2xx body to try the server's `{code, message}`.
const ERROR_BODY_CAP: usize = 64 * 1024;

/// Read client of the diagnostic API, over a host-provided [`kube::Client`] (`diag.sdd`, `Must`).
///
/// Cheap to clone; its `Debug` is written by hand: it shows the config and `client: <opaque>`,
/// nothing of the [`kube::Client`] (whose auth layer carries the token).
#[derive(Clone)]
pub struct DiagClient {
    client: kube::Client,
    config: DiagConfig,
}

impl fmt::Debug for DiagClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The kube::Client field is deliberately absent: its Debug would reach the auth layer,
        // which carries the token (diag.sdd, `Must` « N'exprimer AUCUN jeton… dans un Debug »).
        f.debug_struct("DiagClient")
            .field("config", &self.config)
            .field("client", &"<opaque>")
            .finish()
    }
}

impl DiagClient {
    /// Builds the client over the host-provided [`kube::Client`]: no constructor without a
    /// client, no fallback to `Client::try_default` nor to the providers of `crate::k8s`. The
    /// kernel never reads, replaces nor adds an identity — the request goes out with the client
    /// as it is.
    #[must_use]
    pub fn new(client: kube::Client, config: DiagConfig) -> Self {
        Self { client, config }
    }

    /// Reads one diagnostic item: `GET` on
    /// `/apis/admin.vynil.solidite.fr/v1/namespaces/{namespace}/{kind}/{name}/{item}`, no body,
    /// no query parameter. The path is built from ALREADY validated values (closed list for
    /// `kind` and `item`, DNS-1123 for `namespace` and `name`), never by free interpolation.
    ///
    /// # Errors
    ///
    /// [`crate::Error::Diag`] [`DiagError`]: [`DiagError::InvalidInput`] for a local refusal
    /// (before any request), the server's [`DiagError::Server`] or the pre-server errors
    /// ([`DiagError::Unauthorized`], [`DiagError::Unavailable`], [`DiagError::Unreachable`],
    /// [`DiagError::Timeout`], [`DiagError::BadResponse`]).
    pub async fn get_item(
        &self,
        kind: &str,
        namespace: &str,
        name: &str,
        item: &str,
    ) -> crate::Result<DiagResponse> {
        // Validations locales AVANT toute requête réseau : un refus ne part jamais.
        let kind = validate_inputs(kind, namespace, name, item)?;
        let path = format!("/apis/admin.vynil.solidite.fr/v1/namespaces/{namespace}/{kind}/{name}/{item}");
        let request = http::Request::builder()
            .method(http::Method::GET)
            .uri(path.as_str())
            .body(kube::client::Body::empty())
            .map_err(|_| {
                // La requête n'a pas pu être construite : aucune réponse reçue, le statut
                // vaut `None` (diag.sdd, `Must` « Porter le statut HTTP », issue #81).
                crate::Error::from(DiagError::BadResponse {
                    status: None,
                    message: "cannot build the diagnostic request".to_string(),
                })
            })?;
        // Le délai couvre l'ENSEMBLE envoi + lecture du corps (diag.sdd, `Must`).
        match tokio::time::timeout(self.config.timeout, self.exchange(request)).await {
            Ok(result) => result,
            Err(_elapsed) => Err(crate::Error::from(DiagError::Timeout)),
        }
    }

    /// Envoi brut par `client.send` (le statut n'est pas contrôlé par kube sur cette voie — c'est
    /// ici qu'il est lu), puis lecture bornée du corps ou erreur typée du statut.
    async fn exchange(&self, request: http::Request<kube::client::Body>) -> crate::Result<DiagResponse> {
        // Un échec du transport (connexion refusée, DNS, TLS, canal fermé) est `Unreachable`
        // portant la cause de la chaîne source : le Display d'un kube::Error n'est JAMAIS
        // repris, il peut embarquer l'URL (diag.sdd, `Must`).
        let response = self.client.send(request).await.map_err(|transport| {
            crate::Error::from(DiagError::Unreachable {
                cause: unreachable_cause(&transport),
            })
        })?;
        let status = response.status();
        if status.is_success() {
            self.read_success(response).await
        } else {
            Err(crate::Error::from(
                self.read_error(response, status.as_u16()).await,
            ))
        }
    }

    /// Corps 2xx : type de contenu, en-tête de redactions, puis lecture du corps EN FLUX par
    /// trames, jamais chargée entière avant inspection (diag.sdd, `Must`).
    async fn read_success(
        &self,
        response: http::Response<kube::client::Body>,
    ) -> crate::Result<DiagResponse> {
        // Une réponse 2xx a été reçue : son statut est porté par tout `BadResponse` ultérieur
        // (diag.sdd, `Must` « Porter le statut HTTP », issue #81).
        let status = response.status().as_u16();
        let headers = response.headers();
        let content_type = headers
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(parse_content_type)
            .ok_or_else(|| {
                crate::Error::from(DiagError::BadResponse {
                    status: Some(status),
                    message: "missing or unsupported Content-Type".to_string(),
                })
            })?;
        let redactions = headers
            .get("X-Diag-Redactions")
            .and_then(|value| value.to_str().ok())
            .and_then(parse_redactions);
        let mut body = response.into_body();
        // Pour Json et Yaml le DÉBUT est toujours gardé, quel que soit `keep` ; seule la fin
        // d'un corps Text glisse dans la fenêtre bornée.
        let sliding = matches!(content_type, ContentType::Text) && matches!(self.config.keep, Keep::End);
        let mut kept: Vec<u8> = Vec::new();
        let mut truncated = false;
        // Octets TOTALS du flux lus (branche glissante) : `truncated` vaut `true` dès que le
        // total dépasse `max`, même si le tampon n'a jamais atteint `2 × max` (revue de #77).
        let mut seen = 0usize;
        let mut done = false;
        while !done {
            match body.frame().await {
                Some(Ok(frame)) => {
                    // Une trame-trailer ne porte pas d'octets de corps : rien à conserver.
                    let Ok(data) = frame.into_data() else {
                        continue;
                    };
                    if data.is_empty() {
                        continue;
                    }
                    if sliding {
                        seen = seen.saturating_add(data.len());
                        // Coupe AMORTIE : le tampon ne coupe que lorsque la trame le ferait
                        // dépasser 2 × max (coût linéaire, revue de #77).
                        push_tail(&mut kept, &data, self.config.max_bytes);
                        truncated = seen > self.config.max_bytes;
                    } else {
                        let room = self.config.max_bytes.saturating_sub(kept.len());
                        if data.len() >= room {
                            kept.extend_from_slice(&data[..room]);
                            if data.len() > room {
                                // Garder le début : la lecture s'arrête au plafond.
                                truncated = true;
                                done = true;
                            }
                        } else {
                            kept.extend_from_slice(&data);
                        }
                    }
                }
                None => break,
                Some(Err(transport)) => {
                    return Err(crate::Error::from(DiagError::Unreachable {
                        cause: unreachable_cause(&transport),
                    }));
                }
            }
        }
        if truncated {
            // Les alignements UTF-8 ne s'appliquent QU'à une coupure (diag.sdd, `Handles`
            // « Aucune altération hors troncature ») : tant que `truncated` vaut `false`,
            // `body` est l'image exacte des octets reçus, même UTF-8 invalide.
            if sliding {
                // Coupe finale : le tampon peut porter jusqu'à 2 × max octets entre deux
                // coupures amorties — le ramener aux `max` derniers octets, PUIS aligner la
                // coupure sur une frontière de caractère UTF-8 (les octets de continuation en
                // tête sont les restes d'un caractère coupé).
                if kept.len() > self.config.max_bytes {
                    let drop = kept.len().saturating_sub(self.config.max_bytes);
                    kept.drain(..drop);
                }
                skip_leading_continuations(&mut kept);
            } else if matches!(content_type, ContentType::Text) {
                trim_incomplete_tail(&mut kept);
            }
        }
        let data = if truncated || kept.is_empty() {
            // Un document coupé ou vide n'est pas une valeur (diag.sdd, `Exposes`, `Handles`).
            None
        } else {
            match content_type {
                ContentType::Json => Some(parse_json_body(&kept, status)?),
                ContentType::Yaml => Some(parse_yaml_body(&kept, status)?),
                ContentType::Text => None,
            }
        };
        Ok(DiagResponse {
            body: kept,
            content_type,
            redactions,
            truncated,
            data,
        })
    }

    /// Corps non 2xx : lecture bornée à 64 KiB pour essayer le `{code, message}` serveur (JSON),
    /// puis, sinon, un `Status` kube ou le mapping par statut (diag.sdd, `Must`).
    async fn read_error(&self, response: http::Response<kube::client::Body>, status: u16) -> DiagError {
        let raw = read_error_body(response.into_body()).await;
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&raw)
            && let Some(code) = value.get("code").and_then(serde_json::Value::as_str)
        {
            return match ServerCode::from_code(code) {
                Some(server_code) => DiagError::Server {
                    code: server_code,
                    status,
                    message: value
                        .get("message")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default()
                        .to_string(),
                },
                None => DiagError::BadResponse {
                    status: Some(status),
                    message: format!("server error code {code:?} is not a known DIAG code"),
                },
            };
        }
        // Pas de corps `{code, message}` reconnu : le statut décide. C'est le CORPS, jamais le
        // seul statut, qui distingue un refus du serveur de diagnostic d'un refus du
        // kube-apiserver (diag.sdd, `Must`).
        match status {
            401 | 403 => DiagError::Unauthorized {
                status,
                message: status_message(&raw),
            },
            503 | 404 => DiagError::Unavailable {
                status,
                message: status_message(&raw),
            },
            _ => DiagError::BadResponse {
                status: Some(status),
                message: format!("server returned HTTP {status}"),
            },
        }
    }
}

/// Lecture bornée d'un corps d'erreur (64 KiB) : ce qui est arrivé est gardé, une erreur de corps
/// ou la fin du flux ne changent rien — le statut est déjà connu.
async fn read_error_body(mut body: kube::client::Body) -> Vec<u8> {
    let mut raw: Vec<u8> = Vec::new();
    while raw.len() < ERROR_BODY_CAP {
        let room = ERROR_BODY_CAP.saturating_sub(raw.len());
        match body.frame().await {
            Some(Ok(frame)) => {
                let Ok(data) = frame.into_data() else {
                    continue;
                };
                if data.is_empty() {
                    continue;
                }
                raw.extend_from_slice(&data[..room.min(data.len())]);
            }
            // Fin du flux ou erreur de corps : le statut est déjà connu, ce qui est arrivé est gardé.
            None | Some(Err(_)) => break,
        }
    }
    raw
}

/// The `cause` of [`DiagError::Unreachable`] (issue #81): the `Display` of the DEEPEST source
/// of the transport error's `std::error::Error::source` chain — the chain UNDER the transport
/// error, never its own Display (it can embed the URL). Two exceptions render a FIXED label: a
/// chain passing through a kube authentication error (`authentication failed` — the output of
/// an `exec` plugin can carry a token) and a text containing `://` (`details withheld`). A
/// chain without source renders `transport error`. The text is bounded to 512 characters on a
/// char boundary.
fn unreachable_cause(error: &(dyn std::error::Error + 'static)) -> String {
    // Une erreur d'authentification de kube quelque part dans la chaîne : libellé FIXE — la
    // sortie d'un plugin `exec` peut porter un jeton (diag.sdd, `Must`). Le downcast porte sur
    // CHAQUE maillon, ce qui couvre `kube::Error::Auth` comme l'erreur boxée dans
    // `kube::Error::Service` (la chaîne est parcourue whole).
    let mut deepest: Option<&(dyn std::error::Error + 'static)> = None;
    let mut link = Some(error);
    while let Some(current) = link {
        if current.downcast_ref::<kube::client::AuthError>().is_some() {
            return "authentication failed".to_string();
        }
        match current.source() {
            Some(next) => {
                deepest = Some(next);
                link = Some(next);
            }
            None => link = None,
        }
    }
    // Chaîne sans source : libellé FIXE.
    let Some(deepest) = deepest else {
        return "transport error".to_string();
    };
    // Le Display de la source la plus profonde — la chaîne SOUS l'erreur de transport, jamais
    // son propre Display (il peut embarquer l'URL). Un texte à URL est masqué.
    let text = deepest.to_string();
    if text.contains("://") {
        return "details withheld".to_string();
    }
    // Borné à 512 caractères sur une frontière de caractère.
    text.chars().take(512).collect()
}

/// Le `message` d'un corps `Status` Kubernetes, borné à 512 caractères ; tout autre corps ne
/// relaye rien (diag.sdd, `Must` — relais assumé, utile au diagnostic RBAC).
fn status_message(raw: &[u8]) -> String {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return String::new();
    };
    if value.get("kind").and_then(serde_json::Value::as_str) != Some("Status") {
        return String::new();
    }
    value
        .get("message")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .chars()
        .take(512)
        .collect()
}

/// Formes courtes et plurielles de `kind`, liste fermée, comparaison exacte sensible à la casse.
/// Source unique de la normalisation, partagée avec le double `crate::diag_mock` (sous
/// `diag` + `rhai`) qui normalise le `kind` de ses fixtures avec exactement cette fonction.
pub(crate) fn normalize_kind(kind: &str) -> crate::Result<&'static str> {
    match kind {
        "tenant" | "tenantinstances" => Ok("tenantinstances"),
        "service" | "serviceinstances" => Ok("serviceinstances"),
        "system" | "systeminstances" => Ok("systeminstances"),
        _ => Err(crate::Error::from(DiagError::InvalidInput(format!(
            "unknown kind {kind:?}: expected tenant, service or system (or their plural forms)"
        )))),
    }
}

/// Les validations locales AVANT toute requête (diag.sdd, `Must` « Valider localement ») :
/// liste fermée pour `kind` et `item` (formes courtes ramenées au pluriel), DNS-1123 pour
/// `namespace` et `name`, comparaison exacte sensible à la casse. Rend le `kind` NORMALISÉ.
/// Source unique du noyau et du double `crate::diag_mock`, qui applique exactement les
/// mêmes validations.
pub(crate) fn validate_inputs(
    kind: &str,
    namespace: &str,
    name: &str,
    item: &str,
) -> crate::Result<&'static str> {
    let kind = normalize_kind(kind)?;
    validate_item(item)?;
    validate_dns1123("namespace", namespace)?;
    validate_dns1123("name", name)?;
    Ok(kind)
}

/// La liste fermée des items diagnostiques.
const ITEMS: [&str; 9] = [
    "clusterinfo",
    "vynilconfig",
    "packages",
    "popularitycontest",
    "state",
    "children",
    "agentlog",
    "childlogs",
    "operatorlog",
];

fn validate_item(item: &str) -> crate::Result<()> {
    if ITEMS.contains(&item) {
        Ok(())
    } else {
        Err(crate::Error::from(DiagError::InvalidInput(format!(
            "unknown item {item:?}"
        ))))
    }
}

/// DNS-1123 du serveur `^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`, match ancré complet : premier et
/// dernier caractères alphanumériques minuscules, le reste dans `[a-z0-9.-]`, jamais vide. La
/// série de points embarquée `a..b` passe comme chez le serveur ; `..` nu, un point en tête ou
/// en queue sont refusés.
fn is_dns1123(value: &str) -> bool {
    let bytes = value.as_bytes();
    let alnum = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte| alnum(*byte) || *byte == b'-' || *byte == b'.')
        && bytes.first().is_some_and(|byte| alnum(*byte))
        && bytes.last().is_some_and(|byte| alnum(*byte))
}

fn validate_dns1123(what: &str, value: &str) -> crate::Result<()> {
    if is_dns1123(value) {
        Ok(())
    } else {
        Err(crate::Error::from(DiagError::InvalidInput(format!(
            "invalid {what} {value:?}: must match the DNS-1123 form"
        ))))
    }
}

/// Type de contenu d'un en-tête `Content-Type` : les paramètres (`charset=…`) sont tolérés et
/// ignorés ; tout autre type est [`None`].
fn parse_content_type(value: &str) -> Option<ContentType> {
    let media = value.split(';').next()?.trim().to_ascii_lowercase();
    match media.as_str() {
        "application/json" => Some(ContentType::Json),
        "application/yaml" => Some(ContentType::Yaml),
        "text/plain" => Some(ContentType::Text),
        _ => None,
    }
}

/// En-tête `X-Diag-Redactions` forme `distinct=N;occurrences=M` : [`Some`] seulement si les DEUX
/// clés sont présentes et sont des entiers décimaux ; sinon [`None`], jamais d'erreur.
fn parse_redactions(value: &str) -> Option<Redactions> {
    let mut distinct = None;
    let mut occurrences = None;
    for pair in value.split(';') {
        if let Some((key, number)) = pair.split_once('=') {
            match key {
                "distinct" => distinct = number.parse::<usize>().ok(),
                "occurrences" => occurrences = number.parse::<usize>().ok(),
                _ => {}
            }
        }
    }
    match (distinct, occurrences) {
        (Some(distinct), Some(occurrences)) => Some(Redactions {
            distinct,
            occurrences,
        }),
        _ => None,
    }
}

fn parse_json_body(body: &[u8], status: u16) -> crate::Result<serde_json::Value> {
    serde_json::from_slice(body).map_err(|error| {
        crate::Error::from(DiagError::BadResponse {
            status: Some(status),
            message: format!("JSON body is not valid JSON: {error}"),
        })
    })
}

fn parse_yaml_body(body: &[u8], status: u16) -> crate::Result<serde_json::Value> {
    let text = std::str::from_utf8(body).map_err(|_| {
        crate::Error::from(DiagError::BadResponse {
            status: Some(status),
            message: "YAML body is not valid UTF-8".to_string(),
        })
    })?;
    crate::yaml::yaml_str_to_json(text).map_err(|error| {
        crate::Error::from(DiagError::BadResponse {
            status: Some(status),
            message: format!("YAML body is not valid YAML: {error}"),
        })
    })
}

/// Aligne une coupure de DÉBUT sur une frontière UTF-8 : les octets de continuation en tête du
/// tampon glissant sont les restes d'un caractère coupé.
fn skip_leading_continuations(kept: &mut Vec<u8>) {
    let start = kept
        .iter()
        .position(|byte| (*byte & 0xC0) != 0x80)
        .unwrap_or(kept.len());
    kept.drain(..start);
}

/// Alimente la fenêtre glissante de la troncature par la FIN (revue de #77) : la coupe est
/// AMORTIE — le tampon grossit tant que `kept` plus `data` tient dans `2 × max`, et n'est
/// ramené aux `max` derniers octets de `(kept + data)` que la trame suivante ferait dépasser
/// cette borne, pour que le coût reste linéaire en la taille du flux quel que soit son
/// découpage. Même une trame isolée plus grande que `2 × max` ne laisse jamais le tampon
/// dépasser `2 × max` : seule sa queue est copiée.
fn push_tail(kept: &mut Vec<u8>, data: &[u8], max: usize) {
    let limit = max.saturating_mul(2);
    if kept.len().saturating_add(data.len()) <= limit {
        kept.extend_from_slice(data);
        return;
    }
    // Au-delà de 2 × max : ne conserver que les `max` derniers octets de (kept + data).
    let from_data = data.len().min(max);
    let from_kept = max.saturating_sub(from_data);
    let drop = kept.len().saturating_sub(from_kept);
    kept.drain(..drop);
    kept.extend_from_slice(&data[data.len().saturating_sub(from_data)..]);
}

/// Retire une queue de caractère UTF-8 incomplète (une coupure de FIN qui mordre un caractère) ;
/// un corps invalide au milieu n'est pas une coupure, il est laissé tel quel.
fn trim_incomplete_tail(kept: &mut Vec<u8>) {
    if let Err(error) = std::str::from_utf8(kept)
        && error.error_len().is_none()
    {
        kept.truncate(error.valid_up_to());
    }
}

/// Builds a fresh [`kube::Client`] authenticating with a single USER bearer token — the only
/// « jeton d'un utilisateur » case [`bearer_client`] serves (`diag.sdd`, `Must`).
///
/// Clones `base`, REPLACES its `auth_info` ENTIRELY by
/// `AuthInfo { token: Some(token), ..AuthInfo::default() }` — which drops `token_file`, `exec`,
/// `auth_provider`, the client certificate and the username/password of the base — EMPTIES its
/// per-request `headers` (they can carry an identity: `Impersonate-User`, `X-Remote-User`, a
/// hand-set `Authorization`, sent on EVERY request regardless of `auth_info`) — and builds the
/// client by `Client::try_from`. URL, CA, delays, proxy and compression of the base are kept;
/// a legitimate header the HOST set in the base is therefore LOST for this client. `default_retry`
/// is forced to `false` ON THE COPY (never on the base), so that
/// [`DiagError::Unavailable`] stays distinguishable from a retrying client that would instead
/// exhaust the global deadline.
///
/// # Why not an `Authorization` header per request
///
/// That alternative is FORBIDDEN: kube's auth layer overwrites the header on every request
/// (`headers.insert(AUTHORIZATION, ..)`), so the identity of the base would silently prevail
/// over the user's one.
///
/// # Cost and caching
///
/// The TLS configuration cost is the one of the base and is paid at EVERY call; caching clients
/// per token is the HOST's responsibility, out of scope here.
///
/// # Runtime
///
/// Must be called from within a tokio runtime ([`tokio::runtime::Handle::try_current`]): without
/// one this returns [`crate::Error::Other`] with a fixed message, never a panic.
///
/// # Errors
///
/// [`crate::Error::Diag`] [`DiagError::InvalidInput`] (`DIAGC-001`) for an empty token — no
/// client is built. [`crate::Error::Other`] with a FIXED message when no tokio runtime is
/// current, or when `Client::try_from` fails — the Display of a [`kube::Error`] is never
/// reproduced, it can embed the URL. The token itself appears in NO error message.
pub fn bearer_client(base: &kube::Config, token: &str) -> crate::Result<kube::Client> {
    // Refus local AVANT toute construction : un jeton vide n'est pas une identité (diag.sdd,
    // `Must` « Un jeton vide est refusé »).
    if token.is_empty() {
        return Err(crate::Error::from(DiagError::InvalidInput(
            "empty bearer token".to_string(),
        )));
    }
    // La construction exige un runtime tokio courant : sans lui, `Error::Other` à message
    // FIXE, jamais de panique (diag.sdd, `Handles`).
    if tokio::runtime::Handle::try_current().is_err() {
        return Err(crate::Error::Other(
            "bearer_client requires a running tokio runtime".to_string(),
        ));
    }
    // Clone de la base : ni la base ni aucun client existant n'est touché (diag.sdd,
    // `Must not` « lire, modifier, remplacer, cloner… l'authentification du client reçu »).
    let mut config = base.clone();
    // L'auth ENTIER de la base est remplacé : `token_file`, `exec`, `auth_provider`,
    // certificat client et username/password n'atteignent pas le client (ils prévaudraient
    // sinon — Basic passe devant le jeton inline dans la résolution d'auth de kube).
    config.auth_info = kube::config::AuthInfo {
        token: Some(secrecy::SecretString::new(token.into())),
        ..kube::config::AuthInfo::default()
    };
    // Les en-têtes par requête de la base portent peut-être une identité (`Impersonate-User`,
    // `X-Remote-User`, un `Authorization` posé à la main) : ils survivraient au remplacement
    // d'`auth_info` sinon. Vidés plutôt que filtrés sur la COPIE — les noms d'en-têtes
    // d'identité d'un front-proxy étant configurables côté apiserver (diag.sdd, `Must`
    // bearer_client « VIDE config.headers »).
    config.headers.clear();
    // Le retry est coupé sur la COPIE, jamais sur la base : un `503` persistant doit sortir
    // en `Unavailable` et non épuiser le délai global (diag.sdd, `Must` « Ne PAS contourner
    // le retry » + `bearer_client`).
    config.default_retry = false;
    // Échec de construction : message FIXE — le Display d'un kube::Error n'est JAMAIS repris,
    // il peut embarquer l'URL (diag.sdd, `Handles` et `Must not`).
    kube::Client::try_from(config).map_err(|_config_error| {
        crate::Error::Other("bearer_client could not build the kube client".to_string())
    })
}

// ── Face script (diag.sdd, `Must` « Exposer à la face script ») ─────────────
//
// Gated `rhai` in its entirety: the kernel above keeps no Rhai type in any of its
// signatures, `rhai` is what wires the host module and its double (diag.sdd, `Must`).

#[cfg(feature = "rhai")]
mod script {
    use std::sync::Arc;

    use rhai::{Dynamic, FnNamespace, FuncRegistration, ImmutableString, Map, Module, serde::to_dynamic};

    use super::{DiagClient, DiagError, DiagResponse, ServerCode, validate_inputs};
    use crate::{RhaiRes, engine::documented, rhai_err};


    /// What a script call is served by: the live client, or the fixture table of the
    /// [`crate::diag_mock`] twin — same module shape, same output forms.
    pub(crate) enum Backend {
        /// Real client over the host-provided [`kube::Client`].
        Live(DiagClient),
        /// Fixture table of the mock: the queries to serve and their outcomes, no network.
        Mock(Arc<Vec<MockEntry>>),
    }

    /// One entry of the [`Backend::Mock`] fixture table: the matched query (its `kind` is compared
    /// against the NORMALIZED kind of the script call, exact comparison) and the outcome served
    /// for it — an `Err` is rendered as-is, never rewritten.
    pub(crate) struct MockEntry {
        /// Kind of the matched query, in the normalized (plural) form the comparison uses.
        pub kind: String,
        /// Namespace of the matched query.
        pub namespace: String,
        /// Name of the matched query.
        pub name: String,
        /// Item of the matched query.
        pub item: String,
        /// Outcome served for the matching query.
        pub outcome: Result<DiagResponse, DiagError>,
    }

    /// `///` comment and parameter names of `get_item` (carried under `metadata` only, one source
    /// for the real module and its mock twin).
    pub(crate) const GET_ITEM_DOC: &[&str] = &[
        "/// Read one diagnostic item: `GET` on the vynil instances diagnostic API for `kind`",
        "/// (tenant, service, system or their plural forms), in `namespace`, named `name`, item",
        "/// `item` (clusterinfo, vynilconfig, packages, popularitycontest, state, children,",
        "/// agentlog, childlogs, operatorlog). Renders `#{ body, content_type, redactions,",
        "/// truncated, data }`. Fails as a script error carrying the error code (DIAGC-001 to",
        "/// DIAGC-006 for the client, DIAG-001 to DIAG-007 and DIAG-500 for the server).",
    ];
    pub(crate) const GET_ITEM_PARAMS: &[&str] = &[
        "kind: string",
        "namespace: string",
        "name: string",
        "item: string",
        "map",
    ];

    /// Host module of the diagnostic client: the script function `get_item` bound to `client`,
    /// registrable by [`rhai::Engine::register_static_module`] under the host's chosen name. The
    /// module exposes NOTHING else — no getter of the client, of a token, of a URL, of the
    /// [`crate::diag::DiagConfig`] nor of the [`kube::Config`] (`diag.sdd`, `Must not`). There
    /// is no global
    /// registrar by design.
    #[must_use]
    pub fn diag_module(client: DiagClient) -> Module {
        let mut module = Module::new();
        set_get_item_fn(&mut module, Backend::Live(client));
        module
    }

    /// Poses the script function `get_item` of the host-module shape on `module`, over one
    /// `backend`. Shared verbatim by [`diag_module`] and `diag_mock_module` so the two expose the
    /// same name, metadata and output forms.
    pub(crate) fn set_get_item_fn(module: &mut Module, backend: Backend) {
        let _ = documented(
            FuncRegistration::new("get_item").with_namespace(FnNamespace::Internal),
            GET_ITEM_DOC,
            GET_ITEM_PARAMS,
        )
        .set_into_module(
            module,
            move |kind: ImmutableString,
                  namespace: ImmutableString,
                  name: ImmutableString,
                  item: ImmutableString| {
                get_item_impl(
                    &backend,
                    kind.as_str(),
                    namespace.as_str(),
                    name.as_str(),
                    item.as_str(),
                )
            },
        );
    }

    fn get_item_impl(backend: &Backend, kind: &str, namespace: &str, name: &str, item: &str) -> RhaiRes<Map> {
        match backend {
            Backend::Live(client) => {
                // Le noyau est async : le pont rt::block_on est la seule porte async → sync de la
                // face Rhai. L'échec du noyau revient tel quel : son Display porte le code
                // (DIAGC-… / DIAG-…), jamais un jeton, une URL ni le Display d'un kube::Error.
                let response = crate::rt::block_on(client.get_item(kind, namespace, name, item))
                    .and_then(|result| result);
                response.map_err(rhai_err).and_then(response_to_map)
            }
            Backend::Mock(entries) => {
                // Les MÊMES validations locales que le noyau, AVANT toute consultation des
                // fixtures (diag.sdd, `Must` « Servir le double ») : un refus ne regarde
                // aucune fixture. Une requête valide sans fixture correspondante rend
                // DIAG-002, comme le serveur pour une instance absente.
                let kind = validate_inputs(kind, namespace, name, item).map_err(rhai_err)?;
                mock_response(entries, kind, namespace, name, item)
            }
        }
    }

    /// Response of the mock backend: the outcome of the fixture matching the query exactly
    /// (normalized `kind`, `namespace`, `name`, `item`), [`DiagError::Server`] `DIAG-002` when
    /// no fixture matches.
    fn mock_response(
        entries: &[MockEntry],
        kind: &str,
        namespace: &str,
        name: &str,
        item: &str,
    ) -> RhaiRes<Map> {
        let entry = entries.iter().find(|entry| {
            entry.kind == kind && entry.namespace == namespace && entry.name == name && entry.item == item
        });
        match entry.map(|entry| &entry.outcome) {
            Some(Ok(response)) => response_to_map(response.clone()),
            Some(Err(error)) => Err(rhai_err(crate::Error::from(error.clone()))),
            None => Err(rhai_err(crate::Error::from(DiagError::Server {
                code: ServerCode::InstanceNotFound,
                status: 404,
                message: "Instance not found".to_string(),
            }))),
        }
    }

    /// The [`DiagResponse`] as the script map `{ body, content_type, redactions, truncated, data }`
    /// (`diag.sdd`, `Must` « Exposer à la face script ») : `body` in UTF-8 with replacement,
    /// `content_type` the wire form, `redactions` `#{ distinct, occurrences }` or `()`, `data` the
    /// structured view as a script value or `()`.
    fn response_to_map(response: DiagResponse) -> RhaiRes<Map> {
        let DiagResponse {
            body,
            content_type,
            redactions,
            truncated,
            data,
        } = response;
        let mut map = Map::new();
        map.insert(
            "body".into(),
            Dynamic::from(String::from_utf8_lossy(&body).into_owned()),
        );
        map.insert("content_type".into(), Dynamic::from(content_type.as_str()));
        map.insert("redactions".into(), match redactions {
            Some(redactions) => {
                let mut counts = Map::new();
                // `Dynamic::from` a une version inhérente générique (`T: Variant + Clone`) qui
                // rangerait un `usize` brut en variante custom — invisible du script. Les comptages
                // passent par `INT` (i64), comme `loki.rs` (saturation à `i64::MAX` : inatteignable
                // en pratique, ces comptages viennent d'en-têtes décimaux).
                counts.insert(
                    "distinct".into(),
                    Dynamic::from(i64::try_from(redactions.distinct).unwrap_or(i64::MAX)),
                );
                counts.insert(
                    "occurrences".into(),
                    Dynamic::from(i64::try_from(redactions.occurrences).unwrap_or(i64::MAX)),
                );
                Dynamic::from(counts)
            }
            None => Dynamic::UNIT,
        });
        map.insert("truncated".into(), Dynamic::from(truncated));
        map.insert("data".into(), match data {
            Some(value) => to_dynamic(value)?,
            None => Dynamic::UNIT,
        });
        Ok(map)
    }
}

#[cfg(feature = "rhai")] pub use script::diag_module;
// Shared verbatim by the `crate::diag_mock` twin (same `diag` + `rhai` graph).
#[cfg(feature = "rhai")]
pub(crate) use script::{Backend, MockEntry, set_get_item_fn};

// ── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "rhai")] use rhai::{Dynamic, Engine, Module};
    use rustls::pki_types::pem::PemObject;
    use serde_json::json;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const PREFIX: &str = "/apis/admin.vynil.solidite.fr/v1/namespaces";

    fn path_of(namespace: &str, kind: &str, name: &str, item: &str) -> String {
        format!("{PREFIX}/{namespace}/{kind}/{name}/{item}")
    }

    /// Installe le provider TLS par défaut du processus, une seule fois : sous `--all-features`
    /// plusieurs providers crypto rustls sont compilés (ring via reqwest,
    /// `object_store/aws`) et `kube::Client::try_from` panique tant qu'aucun n'est installé
    /// (diag.sdd, `Handles`). L'erreur « déjà installé » est ignorée : idempotent, sans panique.
    /// Contrainte de l'hôte — JAMAIS de code de production (diag.sdd, `Handles`).
    fn install_provider_once() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    /// Client kube de test sur le faux apiserver, en HTTP clair. `default_retry` est choisi par
    /// le test : kube rejoue 429/503/504 avec backoff par défaut, un faux serveur répondrait le
    /// même statut à chaque appel — `false` pour la plupart des tests, `true` pour verrouiller
    /// « retry actif, 503 persistant ».
    fn kube_client(server: &MockServer, default_retry: bool) -> kube::Client {
        let mut config = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        config.default_retry = default_retry;
        kube_client_from(config)
    }

    /// Construction depuis une config déjà posée : même installation du provider de processus
    /// que `kube_client` (jamais de `try_from` direct ailleurs dans les tests).
    fn kube_client_from(config: kube::Config) -> kube::Client {
        install_provider_once();
        kube::Client::try_from(config).expect("client kube de test")
    }

    fn diag_client(server: &MockServer) -> DiagClient {
        DiagClient::new(kube_client(server, false), DiagConfig::default())
    }

    /// Vrai quand l'erreur est la variante `Diag` du code client attendu : la variante ET le
    /// code du Display sont vérifiés. Les codes serveur (`DIAG-…`) sont appariés par variante
    /// ailleurs, jamais par comparaison de chaîne.
    fn is_client_diag(err: &crate::Error, code: &str) -> bool {
        let crate::Error::Diag(diag) = err else {
            return false;
        };
        let expected = match diag {
            DiagError::InvalidInput(_) => "DIAGC-001",
            DiagError::Unauthorized { .. } => "DIAGC-002",
            DiagError::Unavailable { .. } => "DIAGC-003",
            DiagError::Unreachable { .. } => "DIAGC-004",
            DiagError::Timeout => "DIAGC-005",
            DiagError::BadResponse { .. } => "DIAGC-006",
            DiagError::Server { .. } => return false,
        };
        expected == code && err.to_string().contains(code)
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « chaque item nominal »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_chaque_item_nominal() {
        let server = MockServer::start().await;
        // (item, mime, corps, en-tête X-Diag-Redactions) : les six items caviardants portent
        // l'en-tête, les trois autres non.
        let items: [(&str, &str, &str, Option<&str>); 9] = [
            ("clusterinfo", "application/json", "{\"cluster\":\"c\"}", None),
            (
                "vynilconfig",
                "application/yaml",
                "cluster: c\n",
                Some("distinct=3;occurrences=17"),
            ),
            ("packages", "application/json", "[]", None),
            ("popularitycontest", "application/json", "[]", None),
            (
                "state",
                "application/yaml",
                "phase: Running\n",
                Some("distinct=1;occurrences=4"),
            ),
            (
                "children",
                "application/json",
                "[]",
                Some("distinct=2;occurrences=2"),
            ),
            (
                "agentlog",
                "text/plain",
                "log\n",
                Some("distinct=5;occurrences=9"),
            ),
            (
                "childlogs",
                "text/plain",
                "log\n",
                Some("distinct=5;occurrences=9"),
            ),
            (
                "operatorlog",
                "text/plain",
                "log\n",
                Some("distinct=5;occurrences=9"),
            ),
        ];
        for (item, mime, body, redactions) in items {
            let mut template = ResponseTemplate::new(200).set_body_raw(body, mime);
            if let Some(value) = redactions {
                template = template.append_header("X-Diag-Redactions", value);
            }
            Mock::given(method("GET"))
                .and(path(path_of("ns1", "tenantinstances", "inst", item)))
                .respond_with(template)
                .mount(&server)
                .await;
        }
        let client = diag_client(&server);
        for (item, mime, _body, redactions) in items {
            let resp = client
                .get_item("tenant", "ns1", "inst", item)
                .await
                .unwrap_or_else(|e| panic!("item nominal {item} : {e}"));
            let expected_type = match mime {
                "application/json" => ContentType::Json,
                "application/yaml" => ContentType::Yaml,
                _ => ContentType::Text,
            };
            assert_eq!(resp.content_type, expected_type, "content_type de {item}");
            assert!(!resp.truncated, "{item} sous le plafond");
            match redactions {
                Some(_) => assert_eq!(
                    resp.redactions,
                    Some(match item {
                        "vynilconfig" => Redactions {
                            distinct: 3,
                            occurrences: 17
                        },
                        "state" => Redactions {
                            distinct: 1,
                            occurrences: 4
                        },
                        "children" => Redactions {
                            distinct: 2,
                            occurrences: 2
                        },
                        _ => Redactions {
                            distinct: 5,
                            occurrences: 9
                        },
                    }),
                    "redactions de {item}"
                ),
                None => assert_eq!(resp.redactions, None, "pas d'en-tête pour {item}"),
            }
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « chemin et méthode »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_chemin_et_methode() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_of("ns1", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
            .mount(&server)
            .await;
        let client = diag_client(&server);
        client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect("chemin nominal");
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 1);
        let req = &requests[0];
        assert_eq!(req.method, http::Method::GET, "GET seul");
        assert_eq!(
            req.url.path(),
            path_of("ns1", "tenantinstances", "inst", "state"),
            "chemin exact, forme courte ramenée au pluriel"
        );
        assert!(req.url.query().is_none(), "aucun paramètre de requête");
        assert!(req.body.is_empty(), "aucun corps");
        assert!(
            req.headers.get(http::header::AUTHORIZATION).is_none(),
            "le noyau n'a posé aucun en-tête Authorization lui-même"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « formes courtes de kind »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_formes_courtes_de_kind() {
        let server = MockServer::start().await;
        for (_, plural) in [
            ("tenant", "tenantinstances"),
            ("service", "serviceinstances"),
            ("system", "systeminstances"),
        ] {
            Mock::given(method("GET"))
                .and(path(path_of("ns1", plural, "inst", "state")))
                .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
                .mount(&server)
                .await;
        }
        let client = diag_client(&server);
        for (short, _) in [
            ("tenant", "tenantinstances"),
            ("service", "serviceinstances"),
            ("system", "systeminstances"),
        ] {
            client
                .get_item(short, "ns1", "inst", "state")
                .await
                .unwrap_or_else(|e| panic!("forme courte {short} : {e}"));
        }
        let requests = server.received_requests().await.expect("requêtes reçues");
        let paths: Vec<String> = requests.iter().map(|r| r.url.path().to_string()).collect();
        assert_eq!(
            paths,
            vec![
                path_of("ns1", "tenantinstances", "inst", "state"),
                path_of("ns1", "serviceinstances", "inst", "state"),
                path_of("ns1", "systeminstances", "inst", "state"),
            ],
            "les chemins portent la forme plurielle"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « refus locaux, aucune requête »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_refus_locaux_aucune_requete() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;
        let client = diag_client(&server);
        let refus: [(&str, &str, &str, &str); 9] = [
            ("pods", "ns1", "inst", "state"),
            ("tenant", "ns1", "inst", "secrets"),
            ("tenant", "Bad_NS", "inst", "state"),
            ("tenant", "-a", "inst", "state"),
            ("tenant", "a-", "inst", "state"),
            ("tenant", "..", "inst", "state"),
            ("tenant", "", "inst", "state"),
            ("tenant", "ns1", "Bad Name", "state"),
            ("tenant", "ns1", "a/b", "state"),
        ];
        for (kind, namespace, name, item) in refus {
            let err = client
                .get_item(kind, namespace, name, item)
                .await
                .expect_err("refus local attendu");
            assert!(
                is_client_diag(&err, "DIAGC-001"),
                "InvalidInput attendu, rendu : {err}"
            );
        }
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 0, "aucune requête avant un refus local");
        // `a..b` passe comme chez le serveur (match ancré complet de la regex).
        client
            .get_item("tenant", "a..b", "inst", "state")
            .await
            .expect("la série de points part, même verdict que le serveur");
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 1, "une seule requête : la série de points");
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « valeurs sensibles à la casse et sans normalisation »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_valeurs_sensibles_a_la_casse_sans_normalisation() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "ok": true })))
            .mount(&server)
            .await;
        let client = diag_client(&server);
        let refus: [(&str, &str, &str, &str); 3] = [
            ("Tenant", "ns1", "inst", "state"),
            ("tenant", "ns1", "inst", "State"),
            ("tenant", " ns1 ", "inst", "state"),
        ];
        for (kind, namespace, name, item) in refus {
            let err = client
                .get_item(kind, namespace, name, item)
                .await
                .expect_err("comparaison exacte, sans trim ni normalisation");
            assert!(
                is_client_diag(&err, "DIAGC-001"),
                "InvalidInput attendu, rendu : {err}"
            );
        }
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 0, "aucune requête");
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « redactions lues de l'en-tête »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_redactions_lues_de_len_tete() {
        let server = MockServer::start().await;
        let cas: [(&str, Option<&str>, Option<Redactions>); 4] = [
            (
                "ns-ok",
                Some("distinct=3;occurrences=17"),
                Some(Redactions {
                    distinct: 3,
                    occurrences: 17,
                }),
            ),
            ("ns-seul", Some("distinct=3"), None),
            ("ns-texte", Some("distinct=a;occurrences=1"), None),
            ("ns-absent", None, None),
        ];
        for (namespace, header, _) in &cas {
            let mut template =
                ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml");
            if let Some(value) = header {
                template = template.append_header("X-Diag-Redactions", *value);
            }
            Mock::given(method("GET"))
                .and(path(path_of(namespace, "tenantinstances", "inst", "state")))
                .respond_with(template)
                .mount(&server)
                .await;
        }
        let client = diag_client(&server);
        for (namespace, _header, expected) in &cas {
            let resp = client
                .get_item("tenant", namespace, "inst", "state")
                .await
                .unwrap_or_else(|e| panic!("en-tête {namespace} : {e}"));
            assert_eq!(
                resp.redactions, *expected,
                "redactions de l'en-tête {namespace:?} — jamais d'erreur, jamais de valeur partielle"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « vue structurée du JSON et du YAML »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_vue_structuree_du_json_et_du_yaml() {
        let server = MockServer::start().await;
        let json_body = "{\"cluster\":\"c\",\"n\":2}";
        Mock::given(method("GET"))
            .and(path(path_of("ns-json", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw(json_body, "application/json"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("ns-yaml", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("cluster: c\nn: 2\n", "application/yaml"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("ns-text", "tenantinstances", "inst", "agentlog")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("texte brut\n", "text/plain"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of(
                "ns-json-invalide",
                "tenantinstances",
                "inst",
                "state",
            )))
            .respond_with(ResponseTemplate::new(200).set_body_raw("{pas du json", "application/json"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of(
                "ns-yaml-invalide",
                "tenantinstances",
                "inst",
                "state",
            )))
            .respond_with(ResponseTemplate::new(200).set_body_raw("clé: [non fermé\n", "application/yaml"))
            .mount(&server)
            .await;
        let client = diag_client(&server);

        let resp = client
            .get_item("tenant", "ns-json", "inst", "state")
            .await
            .expect("json complet");
        assert_eq!(resp.body, json_body.as_bytes(), "body : octets bruts");
        assert_eq!(
            resp.data,
            Some(json!({ "cluster": "c", "n": 2 })),
            "data = le JSON du corps"
        );

        let resp = client
            .get_item("tenant", "ns-yaml", "inst", "state")
            .await
            .expect("yaml complet");
        assert_eq!(
            resp.data,
            Some(crate::yaml::yaml_str_to_json("cluster: c\nn: 2\n").expect("yaml valide")),
            "data = la conversion JSON du YAML"
        );

        let resp = client
            .get_item("tenant", "ns-text", "inst", "agentlog")
            .await
            .expect("texte");
        assert_eq!(resp.data, None, "un corps text/plain n'a pas de vue structurée");

        let err = client
            .get_item("tenant", "ns-json-invalide", "inst", "state")
            .await
            .expect_err("json invalide malgré son type");
        assert!(
            is_client_diag(&err, "DIAGC-006"),
            "BadResponse attendu, rendu : {err}"
        );
        let err = client
            .get_item("tenant", "ns-yaml-invalide", "inst", "state")
            .await
            .expect_err("yaml invalide malgré son type");
        assert!(
            is_client_diag(&err, "DIAGC-006"),
            "BadResponse attendu, rendu : {err}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « corps vide en 2xx »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_corps_vide_en_2xx() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_of("ns1", "tenantinstances", "inst", "agentlog")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("", "text/plain"))
            .mount(&server)
            .await;
        let client = diag_client(&server);
        let resp = client
            .get_item("tenant", "ns1", "inst", "agentlog")
            .await
            .expect("un corps vide en 2xx est une réponse, pas une erreur");
        assert!(resp.body.is_empty(), "body vide");
        assert!(!resp.truncated, "rien n'a été perdu : truncated vaut false");
        assert_eq!(
            resp.data, None,
            "un document vide n'est pas une valeur (diag.sdd, `Handles`)"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « type de contenu tolérant et strict »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_type_de_contenu_tolerant_et_strict() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_of("ns-charset", "tenantinstances", "inst", "state")))
            .respond_with(
                ResponseTemplate::new(200).set_body_raw("{\"a\":1}", "application/json; charset=utf-8"),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("ns-html", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("<html></html>", "text/html"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("ns-absent", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"corps sans type".to_vec()))
            .mount(&server)
            .await;
        let client = diag_client(&server);

        let resp = client
            .get_item("tenant", "ns-charset", "inst", "state")
            .await
            .expect("charset toléré et ignoré");
        assert_eq!(resp.content_type, ContentType::Json);

        let err = client
            .get_item("tenant", "ns-html", "inst", "state")
            .await
            .expect_err("text/html n'est pas un type de contenu diagnostique");
        assert!(
            is_client_diag(&err, "DIAGC-006"),
            "BadResponse attendu, rendu : {err}"
        );
        let err = client
            .get_item("tenant", "ns-absent", "inst", "state")
            .await
            .expect_err("type absent");
        assert!(
            is_client_diag(&err, "DIAGC-006"),
            "BadResponse attendu, rendu : {err}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « erreurs du serveur de diagnostic, code conservé »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_erreurs_du_serveur_code_conserve() {
        let server = MockServer::start().await;
        let cas: [(&str, u16, serde_json::Value, ServerCode, &str); 5] = [
            (
                "e1",
                403,
                json!({ "code": "DIAG-001", "message": "refusé" }),
                ServerCode::Denied,
                "DIAG-001",
            ),
            (
                "e2",
                404,
                json!({ "code": "DIAG-002", "message": "absent" }),
                ServerCode::InstanceNotFound,
                "DIAG-002",
            ),
            (
                "e3",
                404,
                json!({ "code": "DIAG-007", "message": "désactivé" }),
                ServerCode::PackagesDisabled,
                "DIAG-007",
            ),
            (
                "e4",
                401,
                json!({ "code": "DIAG-006", "message": "jeton requis" }),
                ServerCode::AuthRequired,
                "DIAG-006",
            ),
            (
                "e5",
                500,
                json!({ "code": "DIAG-500", "message": "interne" }),
                ServerCode::Internal,
                "DIAG-500",
            ),
        ];
        for (namespace, status, body, _, _) in &cas {
            Mock::given(method("GET"))
                .and(path(path_of(namespace, "tenantinstances", "inst", "state")))
                .respond_with(
                    ResponseTemplate::new(*status).set_body_raw(body.to_string(), "application/json"),
                )
                .mount(&server)
                .await;
        }
        let client = diag_client(&server);
        for (namespace, status, body, expected_code, expected_prefix) in &cas {
            let err = client
                .get_item("tenant", namespace, "inst", "state")
                .await
                .expect_err("erreur du serveur de diagnostic");
            match &err {
                crate::Error::Diag(DiagError::Server {
                    code,
                    status: got,
                    message,
                }) => {
                    assert_eq!(*code, *expected_code, "code conservé pour {namespace}");
                    assert_eq!(*got, *status, "statut conservé");
                    assert_eq!(
                        message,
                        body.get("message")
                            .and_then(serde_json::Value::as_str)
                            .expect("message"),
                        "message du serveur conservé"
                    );
                }
                other => panic!("Server attendu pour {namespace}, rendu : {other:?}"),
            }
            assert!(
                err.to_string().starts_with(&format!("{expected_prefix}: ")),
                "Display commençant par le code littéral, rendu : {err}"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « refus du kube-apiserver distingué de celui du serveur »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_refus_du_kube_apiserver_distingue_du_serveur() {
        let server = MockServer::start().await;
        let long = "x".repeat(600);
        Mock::given(method("GET"))
            .and(path(path_of("k1", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(403).set_body_raw(
                json!({ "apiVersion": "v1", "kind": "Status", "message": "forbidden by rbac" }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("k2", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(403).set_body_raw(
                json!({ "apiVersion": "v1", "kind": "Status", "message": long }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("k3", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("k4", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(403).set_body_raw(
                json!({ "code": "DIAG-001", "message": "refusé" }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        let client = diag_client(&server);

        let err = client
            .get_item("tenant", "k1", "inst", "state")
            .await
            .expect_err("refus kube-apiserver");
        match &err {
            crate::Error::Diag(DiagError::Unauthorized { status, message }) => {
                assert_eq!(*status, 403);
                assert_eq!(message, "forbidden by rbac", "message du Status relayé");
            }
            other => panic!("Unauthorized attendu, rendu : {other:?}"),
        }

        let err = client
            .get_item("tenant", "k2", "inst", "state")
            .await
            .expect_err("message borné");
        match &err {
            crate::Error::Diag(DiagError::Unauthorized { message, .. }) => {
                assert_eq!(message.chars().count(), 512, "message borné à 512 caractères");
            }
            other => panic!("Unauthorized attendu, rendu : {other:?}"),
        }

        let err = client
            .get_item("tenant", "k3", "inst", "state")
            .await
            .expect_err("401 sans corps");
        match &err {
            crate::Error::Diag(DiagError::Unauthorized { status, message }) => {
                assert_eq!(*status, 401);
                assert_eq!(message, "", "message vide quand le corps n'est pas un Status");
            }
            other => panic!("Unauthorized attendu, rendu : {other:?}"),
        }

        let err = client
            .get_item("tenant", "k4", "inst", "state")
            .await
            .expect_err("corps DIAG-001");
        match &err {
            crate::Error::Diag(DiagError::Server { code, .. }) => {
                assert_eq!(
                    *code,
                    ServerCode::Denied,
                    "le CORPS distingue, pas le statut seul"
                );
            }
            other => panic!("Server attendu, rendu : {other:?}"),
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « API agrégée indisponible »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_api_agregee_indisponible() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_of("u1", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(503).set_body_raw("<html>upstream</html>", "text/html"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("u2", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(404).set_body_raw(
                json!({ "kind": "Status", "message": "no route" }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("u3", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(404).set_body_raw(
                json!({ "code": "DIAG-002", "message": "absent" }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        let client = diag_client(&server);

        let err = client
            .get_item("tenant", "u1", "inst", "state")
            .await
            .expect_err("503 d'apiserver");
        match &err {
            crate::Error::Diag(DiagError::Unavailable { status, .. }) => assert_eq!(*status, 503),
            other => panic!("Unavailable attendu, rendu : {other:?}"),
        }
        let err = client
            .get_item("tenant", "u2", "inst", "state")
            .await
            .expect_err("404 sans corps DIAG-…");
        match &err {
            crate::Error::Diag(DiagError::Unavailable { status, .. }) => assert_eq!(*status, 404),
            other => panic!("Unavailable attendu, rendu : {other:?}"),
        }
        let err = client
            .get_item("tenant", "u3", "inst", "state")
            .await
            .expect_err("404 DIAG-002");
        match &err {
            crate::Error::Diag(DiagError::Server { code, .. }) => {
                assert_eq!(*code, ServerCode::InstanceNotFound, "pas Unavailable");
            }
            other => panic!("Server attendu, rendu : {other:?}"),
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « retry actif, 503 persistant »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_retry_actif_503_persistant() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        // Client au défaut de kube (`default_retry = true`) : le 503 est rejoué avec backoff
        // exponentiel, la requête n'atteint pas le noyau et épuise le délai global — le noyau
        // ne contourne PAS le retry du client reçu (diag.sdd, Must « Ne PAS contourner le
        // retry »).
        let client = DiagClient::new(kube_client(&server, true), DiagConfig {
            timeout: Duration::from_secs(2),
            ..DiagConfig::default()
        });
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("503 persistant sur un client à retry actif");
        assert!(
            is_client_diag(&err, "DIAGC-005"),
            "Timeout attendu, pas Unavailable : rendu {err}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « corps non tronqué intact »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_corps_non_tronque_intact() {
        let server = MockServer::start().await;
        // text/plain plus petit que max_bytes : un octet de continuation (0x80) en tête et une
        // séquence incomplète (0xC3) en queue — UTF-8 invalide qui n'est PAS une coupure, à
        // conserver à l'octet près (diag.sdd, `Handles` « Aucune altération hors troncature »).
        let mut body = vec![0x80u8];
        body.extend_from_slice(b"texte brut");
        body.push(0xC3);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body.clone(), "text/plain"))
            .mount(&server)
            .await;
        for keep in [Keep::End, Keep::Start] {
            let client = DiagClient::new(kube_client(&server, false), DiagConfig {
                max_bytes: 1_000,
                keep,
                ..DiagConfig::default()
            });
            let resp = client
                .get_item("tenant", "ns1", "inst", "agentlog")
                .await
                .expect("corps sous le plafond");
            assert!(!resp.truncated, "keep={keep:?} : corps sous le plafond");
            assert_eq!(
                resp.body, body,
                "keep={keep:?} : l'alignement UTF-8 ne s'applique qu'à une coupure"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « statut ou code inattendu »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_statut_ou_code_inattendu() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_of("x1", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("x2", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(502).set_body_raw("<html></html>", "text/html"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("x3", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(400).set_body_raw(
                json!({ "code": "DIAG-042", "message": "?" }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        let client = diag_client(&server);
        for namespace in ["x1", "x2", "x3"] {
            let err = client
                .get_item("tenant", namespace, "inst", "state")
                .await
                .expect_err("statut ou code inattendu");
            assert!(
                is_client_diag(&err, "DIAGC-006"),
                "BadResponse attendu pour {namespace}, rendu : {err}"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « statut d'une réponse inattendue »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_statut_dune_reponse_inattendue() {
        let server = MockServer::start().await;
        // 500 sans corps `DIAG-…` : BadResponse portant le statut reçu.
        Mock::given(method("GET"))
            .and(path(path_of("s500", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        // 200 sans Content-Type : une réponse a été reçue — 2xx compris — le statut est
        // porté aussi.
        Mock::given(method("GET"))
            .and(path(path_of("s200", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"corps sans type".to_vec()))
            .mount(&server)
            .await;
        let client = diag_client(&server);

        let err = client
            .get_item("tenant", "s500", "inst", "state")
            .await
            .expect_err("500 sans corps DIAG-…");
        match &err {
            crate::Error::Diag(DiagError::BadResponse { status, .. }) => {
                assert_eq!(*status, Some(500), "statut porté dès qu'une réponse est reçue");
            }
            other => panic!("BadResponse attendu, rendu : {other:?}"),
        }
        assert!(
            err.to_string().contains("DIAGC-006"),
            "code client stable, rendu : {err}"
        );

        let err = client
            .get_item("tenant", "s200", "inst", "state")
            .await
            .expect_err("200 sans Content-Type");
        match &err {
            crate::Error::Diag(DiagError::BadResponse { status, .. }) => {
                assert_eq!(*status, Some(200), "2xx compris : la réponse a été reçue");
            }
            other => panic!("BadResponse attendu, rendu : {other:?}"),
        }
        assert!(
            err.to_string().contains("DIAGC-006"),
            "code client stable, rendu : {err}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « source injoignable sans fuite d'URL »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_source_injoignable_sans_fuite_url() {
        // Port fermé : la connexion est refusée. L'URL porte des identifiants — aucune sortie
        // ne doit les reprendre, ni le Display d'un kube::Error.
        let config = kube::Config::new(
            "https://user:pass@127.0.0.1:1"
                .parse()
                .expect("uri aux identifiants"),
        );
        let client = DiagClient::new(kube_client_from(config), DiagConfig::default());
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("source injoignable");
        assert!(
            is_client_diag(&err, "DIAGC-004"),
            "Unreachable attendu, rendu : {err}"
        );
        let shown = format!("{err}");
        let debugged = format!("{err:?}");
        for needle in ["user", "pass", "127.0.0.1"] {
            assert!(
                !shown.contains(needle),
                "fuite {needle:?} dans le Display : {shown}"
            );
            assert!(
                !debugged.contains(needle),
                "fuite {needle:?} dans le Debug : {debugged}"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « la cause distingue les échecs de transport »
    // ══════════════════════════════════════════════════════════════════════

    /// PEM d'un certificat AUTO-SIGNÉ (CN=diag-tls-test, RSA 2048, SAN `localhost` +
    /// `127.0.0.1`, valide jusqu'en 2126), généré UNE fois avec la CLI openssl :
    /// `openssl req -x509 -newkey rsa:2048 -nodes -days 36500 -subj "/CN=diag-tls-test"
    /// -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"`. Aucune autorité connue du
    /// client (racines du système) ne le signe : la vérification de la chaîne échoue —
    /// Scenario « la cause distingue les échecs de transport » (issue #81). Constante de
    /// test uniquement, jamais de code de production.
    const TLS_TEST_CERT_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDLzCCAhegAwIBAgIUXVzCtTC66UfkApZo3IjvAPKrMMMwDQYJKoZIhvcNAQEL
BQAwGDEWMBQGA1UEAwwNZGlhZy10bHMtdGVzdDAgFw0yNjEyMTYxMjI3MTlaGA8y
MTI2MTEyMjEyMjcxOVowGDEWMBQGA1UEAwwNZGlhZy10bHMtdGVzdDCCASIwDQYJ
KoZIhvcNAQEBBQADggEPADCCAQoCggEBAPoPNtOiZI6ASk0bRPJKB4v5olGXmobr
OWHgqgSIP+oMVVReFfstmWRC2YsgIPWnnTSJZP64LD6/a6uJYvgvFaVE1ue/GPt7
yHZrJqrz7Qca3VVipqG4d9MAJqLWCC00Wc1TtviBoJyKxursZIH5mE0so51Dz4V6
OqEaABck93zrZzi0ma6tc77mU1DsXnEV9W6dRtxw8odcdy9q/Qro4snBjtI6mayW
Y98BS1MulVUCJBHcJI5RD8w2vC1HmwWhyBhCk86dKPKvaQgrzA8P4+CsaQL9+NwY
eNbdId2fWLtn2/Wyq8nmOp7y+xN7Z3U9F+57vOdfYzZZO3Gg6+VrOAECAwEAAaNv
MG0wHQYDVR0OBBYEFGwXaNe+eiX+CjQFNSqRV+3b/JlGMB8GA1UdIwQYMBaAFGwX
aNe+eiX+CjQFNSqRV+3b/JlGMA8GA1UdEwEB/wQFMAMBAf8wGgYDVR0RBBMwEYIJ
bG9jYWxob3N0hwR/AAABMA0GCSqGSIb3DQEBCwUAA4IBAQCLN3SIRpRz6VJTS9qq
qoqLaqPraS537/zA+eWPzuEzWT/RrrPs/nDJHDwfYhto2rVPYEP5f+mZA4tWCxHD
OX0mZ8Ou6A4Q4+iOHNT4fQIUQCnkla/69M20Iz2OAyapLnvN8h1UVvstXohtn9hb
xn+JH5PkyStogLoL3JIetFPNMp1XDOpPlzSoBANwDMurm9GJ042Tzo1Tlxu6q+Sj
dPjpjQCWIrflilix6qhMIWbOApmiCbzh/P1DdE0pQ+CXnvhzRQ0QJthDvFElvnpI
XrNIfHHEIy0uENvr5MTuW6cv3ET0gIfIT0Y0lgWRiespnhRsLRH4juKdvbN+mbk6
dO8n
-----END CERTIFICATE-----";

    /// Clé privée PKCS#8 du certificat ci-dessus (même génération openssl).
    const TLS_TEST_KEY_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQD6DzbTomSOgEpN
G0TySgeL+aJRl5qG6zlh4KoEiD/qDFVUXhX7LZlkQtmLICD1p500iWT+uCw+v2ur
iWL4LxWlRNbnvxj7e8h2ayaq8+0HGt1VYqahuHfTACai1ggtNFnNU7b4gaCcisbq
7GSB+ZhNLKOdQ8+FejqhGgAXJPd862c4tJmurXO+5lNQ7F5xFfVunUbccPKHXHcv
av0K6OLJwY7SOpmslmPfAUtTLpVVAiQR3CSOUQ/MNrwtR5sFocgYQpPOnSjyr2kI
K8wPD+PgrGkC/fjcGHjW3SHdn1i7Z9v1sqvJ5jqe8vsTe2d1PRfue7znX2M2WTtx
oOvlazgBAgMBAAECggEAK2Sr/j5SRmNPYYGPrZ74n8r+ZrvQ+kREBS7sOhSdyMMC
pL0eAeRIF9y87RZyecawMl98WfKCZRIpQE97T/e1wSQIyhcAohV5NEmEYIqrUX4R
NiHEKlC9ZG2EhuHu8c9BnS6/k/DEux2fBsHmcCKs0gmiy+XqU26iUXYWWW3WD8Rf
KKpWQTCjVOpYcCdXcO1up2PjLwS6DfBTzLLuZYvTZAJSwKoSfY2njI5nKnM+3zGB
FKu3zLE4K9D+P89bGg2R4UAyuvmEwg0Mb+cfQou+m1Wie9grNcaiXpVnCdT7Kkj7
G92DzF8c27qc27+RAgh8trY2nQLSl8s5IvGKck61JQKBgQD/HAAK9uY/ulPWsX/y
1WihlyINhAfwCg1kWmUqRer1Ur/uJ7hpjSqra+MJX/YeS5NQEAqtCK3oNde8J12v
LXR08jdnZwFcb6S49fBna77lC3Uxit/62NvasXC2/RsLFfaKftUxAJqiIgE2udsW
piewrXHJIVa7ORwITH24FEDsDQKBgQD67rNgpSGNUEk7Qm8riHqa6k3qWryCPD8d
QO4kBQiH/PVPC5Yt0AlD7BUEleypPyT6ZNUv9CNiuF/R+lGapFDemJyk+EB814xm
0E3+cdQC2tCy/6bYilszKxtVe05XZfj6D8igSOlsstKWuE4E5zQAA2n2CsIUXcnS
LJFC+x1axQKBgBsdqMuBjtu7PGoXl9gB4ws5+z6giA91ohLGoPYrVFwbHZd81Vcy
0BREdW9rqcdylQfvjJLz1zhVcMbpEEYseLJthIITKsveeg3G5nS3uSSzYRORBVmu
b0ABmE96+8Lj5L632IVK4STWpHZiruzrYFChPvT3/DYOTfJ73ukQDg6JAoGANR4s
aIvsI07YgavZfpygX4Szw6U7fFImhhnFj2hlWuwIPZhVTRNZssAZ3uOhul38hOit
XD5Q80fWOMvFVHfuCoDBwAYxGHxEY0s7B16vI3+QaCPH/NSk45r/aUP13HhgkQag
UJW+m9zqyS7wjQcoMcyHNKcoWElWPKBki4o+t4UCgYB0lF7Rbj10bri1JmjZXFE8
diHaxBJs48sY/g6VNtm9ghH1PWu89ehvH+6bgN2ALJD7CuiSP/Z+zkYOhtyxh0mR
9OprSSjt2XGxNPCrc6oyOq9Ym6Ptnd672mM0tUHIzeyCCv4cC9JN9YY2juzh4Dxn
f1oHarAeFQdfT3pwGuFg9A==
-----END PRIVATE KEY-----";

    /// Faux serveur TLS : accepte UNE connexion, lit le `ClientHello` en octets bruts, répond
    /// `ServerHello` + certificat auto-signé via `rustls::ServerConnection`, puis se tait.
    /// Le client refuse le certificat pendant la vérification de la chaîne ; la requête
    /// n'aboutit jamais. Rend l'adresse du serveur.
    async fn spawn_untrusted_tls_server() -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind du faux serveur TLS");
        let addr = listener.local_addr().expect("adresse du faux serveur TLS");
        install_provider_once();
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(TLS_TEST_CERT_PEM.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .expect("certificat PEM de test");
        assert!(!certs.is_empty(), "le PEM de test porte au moins un certificat");
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(TLS_TEST_KEY_PEM.as_bytes())
            .expect("clé PEM de test");
        let server_config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("config TLS de test");
        tokio::spawn(async move {
            let Ok((mut stream, _peer)) = listener.accept().await else {
                return;
            };
            let Ok(mut conn) = rustls::ServerConnection::new(std::sync::Arc::new(server_config)) else {
                return;
            };
            let mut raw = [0u8; 16 * 1024];
            loop {
                let read = tokio::io::AsyncReadExt::read(&mut stream, &mut raw).await;
                let Ok(count) = read else {
                    return;
                };
                if count == 0 {
                    return;
                }
                let mut input: &[u8] = &raw[..count];
                if conn.read_tls(&mut input).is_err() || conn.process_new_packets().is_err() {
                    return;
                }
                let mut flight = Vec::new();
                if conn.write_tls(&mut flight).is_err() || flight.is_empty() {
                    continue;
                }
                if tokio::io::AsyncWriteExt::write_all(&mut stream, &flight)
                    .await
                    .is_err()
                {
                    return;
                }
                // Vol envoyé : le client refusera le certificat auto-signé — jamais de
                // réponse HTTP, la connexion meurt avec le client.
                return;
            }
        });
        addr
    }

    /// La `cause` d'une erreur [`DiagError::Unreachable`] attendue (`DIAGC-004`).
    fn unreachable_of(err: &crate::Error) -> String {
        match err {
            crate::Error::Diag(DiagError::Unreachable { cause }) => cause.clone(),
            other => panic!("Unreachable attendu, rendu : {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_cause_distingue_les_echecs_de_transport() {
        // (a) Port fermé : la connexion est refusée. URL de base À IDENTIFIANTS — aucune
        // cause ne doit les reprendre.
        let mut config = kube::Config::new(
            "https://user:pass@127.0.0.1:1"
                .parse()
                .expect("uri aux identifiants"),
        );
        config.auth_info.token = Some(secrecy::SecretString::new("jeton-secret".into()));
        let client = DiagClient::new(kube_client_from(config), DiagConfig::default());
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("source injoignable (port fermé)");
        let cause_closed = unreachable_of(&err);

        // (b) Serveur TLS dont le certificat n'est signé par aucune autorité connue du
        // client : la vérification de la chaîne échoue. URL de base à identifiants aussi.
        let addr = spawn_untrusted_tls_server().await;
        let mut config = kube::Config::new(
            format!("https://user:pass@{addr}")
                .parse()
                .expect("uri TLS aux identifiants"),
        );
        config.auth_info.token = Some(secrecy::SecretString::new("jeton-secret".into()));
        let client = DiagClient::new(kube_client_from(config), DiagConfig {
            timeout: Duration::from_secs(10),
            ..DiagConfig::default()
        });
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("certificat inconnu du client");
        let cause_tls = unreachable_of(&err);

        // Les deux erreurs sont `Unreachable` et leurs causes DIFFÈRENT ; la seconde nomme
        // le certificat.
        assert_ne!(
            cause_closed, cause_tls,
            "les causes distinguent les deux échecs de transport"
        );
        assert!(
            cause_tls.contains("certificate"),
            "la cause du serveur TLS nomme le certificat : {cause_tls:?}"
        );
        // Aucune cause ne contient l'URL ni le jeton — y compris avec une URL de base à
        // identifiants (les deux cas portent `user:pass@…`).
        for cause in [&cause_closed, &cause_tls] {
            for needle in ["://", "user", "pass", "127.0.0.1", "jeton-secret"] {
                assert!(
                    !cause.contains(needle),
                    "fuite {needle:?} dans la cause : {cause:?}"
                );
            }
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « cause d'authentification et texte à URL masqués » — la fonction
    // privée `unreachable_cause` est testée SANS réseau : des chaînes d'erreur
    // composites suffisent.
    // ══════════════════════════════════════════════════════════════════════

    /// Erreur de test au texte arbitraire : compose des chaînes d'erreur sans réseau.
    #[derive(Debug)]
    struct TextError(String);

    impl fmt::Display for TextError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl std::error::Error for TextError {}

    /// Enveloppe de test : une erreur dont la `source` est `inner`, pour composer des
    /// chaînes d'erreur à plusieurs maillons. Son propre Display est FIXE — il ne doit
    /// jamais être repris (c'est la chaîne SOUS l'erreur de transport qui rend).
    #[derive(Debug)]
    struct WrappedError {
        inner: Box<dyn std::error::Error + Send + Sync>,
    }

    impl fmt::Display for WrappedError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("transport failed")
        }
    }

    impl std::error::Error for WrappedError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&*self.inner)
        }
    }

    #[test]
    fn scenario_cause_authentification_et_texte_url_masques() {
        // Chaîne passant par une erreur d'authentification de kube dont le texte porte un
        // jeton : la sortie d'un plugin `exec` peut porter un jeton — libellé FIXE, jamais
        // le texte. Les DEUX formes de kube sont couvertes : `kube::Error::Auth` comme
        // l'erreur boxée dans `kube::Error::Service`.
        let secret = "exec plugin output: SECRET-TOKEN-XYZ";
        let error = kube::Error::Auth(kube::client::AuthError::AuthExec(secret.to_string()));
        assert_eq!(
            unreachable_cause(&error),
            "authentication failed",
            "kube::Error::Auth : libellé fixe"
        );
        let error = kube::Error::Service(Box::new(kube::client::AuthError::AuthExec(secret.to_string())));
        assert_eq!(
            unreachable_cause(&error),
            "authentication failed",
            "erreur d'authentification boxée dans kube::Error::Service : libellé fixe"
        );
        // Sous une erreur de transport enveloppante : la chaîne entière est parcourue.
        let error = WrappedError {
            inner: Box::new(kube::Error::Auth(kube::client::AuthError::AuthExec(
                secret.to_string(),
            ))),
        };
        assert_eq!(
            unreachable_cause(&error),
            "authentication failed",
            "chaîne sous une erreur de transport : libellé fixe"
        );

        // Chaîne dont la source la plus profonde contient une URL : libellé FIXE.
        let error = WrappedError {
            inner: Box::new(TextError("https://user:pass@host:6443/probe".to_string())),
        };
        assert_eq!(
            unreachable_cause(&error),
            "details withheld",
            "texte à URL : libellé fixe"
        );
    }

    /// Chaîne sans source : libellé FIXE `transport error`.
    #[test]
    fn cause_chaine_sans_source_transport_error() {
        let error = TextError("boom".to_string());
        assert_eq!(unreachable_cause(&error), "transport error");
    }

    /// La source la PLUS PROFONDE rend : les maillons intermédiaires sont ignorés, le
    /// Display de l'erreur de transport elle-même ne l'est JAMAIS.
    #[test]
    fn cause_source_la_plus_profonde_reprise() {
        let error = WrappedError {
            inner: Box::new(TextError("Connection refused (os error 111)".to_string())),
        };
        assert_eq!(unreachable_cause(&error), "Connection refused (os error 111)");
        // Deux maillons sous l'enveloppe : c'est le PLUS PROFOND qui rend.
        let error = WrappedError {
            inner: Box::new(WrappedError {
                inner: Box::new(TextError("invalid peer certificate: UnknownIssuer".to_string())),
            }),
        };
        assert_eq!(
            unreachable_cause(&error),
            "invalid peer certificate: UnknownIssuer"
        );
    }

    /// Borné à 512 CARACTÈRES sur une frontière de caractère : jamais au milieu d'un
    /// caractère multi-octets.
    #[test]
    fn cause_bornee_512_caracteres_sur_frontiere() {
        let long: String = "é😀".repeat(300);
        assert_eq!(long.chars().count(), 600);
        let error = WrappedError {
            inner: Box::new(TextError(long)),
        };
        let cause = unreachable_cause(&error);
        assert_eq!(cause.chars().count(), 512, "bornée à 512 caractères");
        let expected: String = "é😀".repeat(256);
        assert_eq!(
            cause, expected,
            "préfixe de 512 caractères, coupe sur frontière de caractère"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « délai dépassé »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_delai_depasse() {
        // (a) une réponse retardée au-delà du délai global
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("phase: Running\n", "application/yaml")
                    .set_delay(Duration::from_secs(5)),
            )
            .mount(&server)
            .await;
        let client = DiagClient::new(kube_client(&server, false), DiagConfig {
            timeout: Duration::from_millis(200),
            ..DiagConfig::default()
        });
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("réponse retardée au-delà du délai");
        assert!(
            is_client_diag(&err, "DIAGC-005"),
            "Timeout attendu, rendu : {err}"
        );

        // (b) un corps stoppé en plein flux : en-têtes + une trame, puis le silence
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind du faux serveur tronqué");
        let addr = listener.local_addr().expect("adresse du faux serveur");
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 2048];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let head: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, head).await;
            std::future::pending::<()>().await;
        });
        let mut config = kube::Config::new(format!("http://{addr}").parse().expect("uri tronquée"));
        config.default_retry = false;
        let client = DiagClient::new(kube_client_from(config), DiagConfig {
            timeout: Duration::from_millis(300),
            ..DiagConfig::default()
        });
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("corps stoppé en plein flux");
        assert!(
            is_client_diag(&err, "DIAGC-005"),
            "Timeout attendu, rendu : {err}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « dépassement du plafond sur un log, fin conservée »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_depassement_du_plafond_sur_un_log_fin_conservee() {
        let server = MockServer::start().await;
        // «aé» répété : 3 octets par unité, 100 002 octets ; la fenêtre des 1 000 derniers
        // commence au milieu d'un « é » (octet de continuation), la coupure doit tomber sur
        // une frontière UTF-8.
        let stream: Vec<u8> = "aé".repeat(33_334).into_bytes();
        assert_eq!(stream.len(), 100_002);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(stream.clone(), "text/plain"))
            .mount(&server)
            .await;
        let client = DiagClient::new(kube_client(&server, false), DiagConfig {
            max_bytes: 1_000,
            keep: Keep::End,
            ..DiagConfig::default()
        });
        let resp = client
            .get_item("tenant", "ns1", "inst", "agentlog")
            .await
            .expect("une troncature annoncée n'est pas une erreur");
        assert!(resp.truncated, "dépassement : truncated: true");
        assert!(resp.body.len() <= 1_000, "body borné par max_bytes");
        assert!(
            std::str::from_utf8(&resp.body).is_ok(),
            "la coupure tombe sur une frontière de caractère UTF-8"
        );
        assert_eq!(
            resp.body,
            stream[stream.len() - resp.body.len()..],
            "c'est la FIN du flux qui est gardée"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « dépassement du plafond sur un log, début conservé »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_depassement_du_plafond_sur_un_log_debut_conservee() {
        let server = MockServer::start().await;
        let stream: Vec<u8> = "aé".repeat(33_334).into_bytes();
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(stream.clone(), "text/plain"))
            .mount(&server)
            .await;
        // Début conservé : les premiers octets, la lecture s'arrête au plafond.
        let client = DiagClient::new(kube_client(&server, false), DiagConfig {
            max_bytes: 1_000,
            keep: Keep::Start,
            ..DiagConfig::default()
        });
        let resp = client
            .get_item("tenant", "ns1", "inst", "agentlog")
            .await
            .expect("début conservé");
        assert!(resp.truncated);
        assert_eq!(resp.body, stream[..1_000], "c'est le DÉBUT qui est gardé");

        // Plafond mordant un caractère : la queue incomplète est retirée (frontière UTF-8).
        let client = DiagClient::new(kube_client(&server, false), DiagConfig {
            max_bytes: 1_001,
            keep: Keep::Start,
            ..DiagConfig::default()
        });
        let resp = client
            .get_item("tenant", "ns1", "inst", "agentlog")
            .await
            .expect("début conservé, coupure sur frontière");
        assert!(resp.truncated);
        assert_eq!(
            resp.body,
            stream[..1_000],
            "l'octet de tête d'un caractère incomplet n'est pas conservé"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « dépassement sur un JSON ou un YAML »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_depassement_sur_un_json_ou_un_yaml() {
        let server = MockServer::start().await;
        let big_json = format!("{{\"blob\":\"{}\"}}", "x".repeat(50_000));
        let big_yaml = format!("blob: {}\n", "x".repeat(50_000));
        Mock::given(method("GET"))
            .and(path(path_of("big-json", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw(big_json.clone(), "application/json"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("big-yaml", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw(big_yaml.clone(), "application/yaml"))
            .mount(&server)
            .await;
        // keep = End : pour Json et Yaml le DÉBUT est toujours gardé, quel que soit keep.
        let client = DiagClient::new(kube_client(&server, false), DiagConfig {
            max_bytes: 1_000,
            keep: Keep::End,
            ..DiagConfig::default()
        });
        for (namespace, served) in [("big-json", &big_json), ("big-yaml", &big_yaml)] {
            let resp = client
                .get_item("tenant", namespace, "inst", "state")
                .await
                .expect("dépassement JSON/YAML");
            assert!(resp.truncated, "dépassement {namespace}");
            assert_eq!(
                resp.body,
                served.as_bytes()[..1_000],
                "le DÉBUT du flux est gardé pour {namespace}"
            );
            assert_eq!(resp.data, None, "un document coupé n'est pas une valeur");
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « plafond pile atteint »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_plafond_pile_atteint() {
        let server = MockServer::start().await;
        let exact_text = "y".repeat(1_000);
        Mock::given(method("GET"))
            .and(path(path_of("pile-text", "tenantinstances", "inst", "agentlog")))
            .respond_with(ResponseTemplate::new(200).set_body_raw(exact_text.clone(), "text/plain"))
            .mount(&server)
            .await;
        // {"blob":"…"} de exactement 1 000 octets : 9 + 989 + 2.
        let exact_json = format!("{{\"blob\":\"{}\"}}", "y".repeat(989));
        assert_eq!(exact_json.len(), 1_000);
        Mock::given(method("GET"))
            .and(path(path_of("pile-json", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw(exact_json.clone(), "application/json"))
            .mount(&server)
            .await;
        let client = DiagClient::new(kube_client(&server, false), DiagConfig {
            max_bytes: 1_000,
            ..DiagConfig::default()
        });
        let resp = client
            .get_item("tenant", "pile-text", "inst", "agentlog")
            .await
            .expect("plafond pile");
        assert!(
            !resp.truncated,
            "plafond atteint pile sur la fin : rien n'a été perdu"
        );
        assert_eq!(resp.body, exact_text.into_bytes());

        let resp = client
            .get_item("tenant", "pile-json", "inst", "state")
            .await
            .expect("plafond pile JSON");
        assert!(!resp.truncated);
        assert_eq!(resp.body, exact_json.as_bytes());
        assert!(
            resp.data.is_some(),
            "lu en entier : la vue structurée est présente"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « le noyau n'ajoute aucune identité »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_le_noyau_najoute_aucune_identite() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
            .mount(&server)
            .await;
        // Client de test sans auth : la requête reçue ne porte aucun en-tête Authorization.
        let client = diag_client(&server);
        client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect("requête nominale sans identité");
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 1);
        assert!(
            requests[0].headers.get(http::header::AUTHORIZATION).is_none(),
            "aucun en-tête Authorization posé par le noyau"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Verrou des Must sans Scenario propre : la config par défaut est bornée
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn config_par_defaut_bornee() {
        let cfg = DiagConfig::default();
        assert!(cfg.max_bytes > 0, "jamais « illimité » implicite");
        assert!(cfg.timeout > Duration::ZERO, "délai par défaut sûr");
        assert_eq!(cfg.keep, Keep::End, "la fin d'un log est le cas courant");
    }

    // ══════════════════════════════════════════════════════════════════════
    // Preuves du lot (a) : trames multiples, Debug de DiagClient, relais 512
    // ══════════════════════════════════════════════════════════════════════

    /// Écrit une trame chunked (longueur hexadécimale + données + CRLF) sur le socket brut.
    async fn write_chunk(sock: &mut tokio::net::TcpStream, data: &[u8]) {
        let head = format!("{:x}\r\n", data.len());
        tokio::io::AsyncWriteExt::write_all(sock, head.as_bytes())
            .await
            .expect("longueur hexadécimale de trame");
        tokio::io::AsyncWriteExt::write_all(sock, data)
            .await
            .expect("données de trame");
        tokio::io::AsyncWriteExt::write_all(sock, b"\r\n")
            .await
            .expect("CRLF de trame");
    }

    /// Scenario « dépassement du plafond sur un log, début conservé » sur des TRAMES
    // MULTIPLES : un faux serveur TCP brut qui sert un corps `text/plain` chunked en
    // plusieurs trames (80 KiB en 10 trames de 8 KiB) puis reste silencieux, socket ouvert.
    // Un client qui continuerait de lire épuiserait le délai global : `get_item` doit revenir
    // AVANT, avec `truncated: true` et les premiers octets — la lecture s'arrête au plafond.
    #[tokio::test(flavor = "multi_thread")]
    async fn trames_multiples_keep_start_lecture_arrete_au_plafond() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind du faux serveur brut");
        let addr = listener.local_addr().expect("adresse du faux serveur");
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.expect("accept");
            let mut buf = [0u8; 2048];
            let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
            let head = b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n";
            let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, head).await;
            let chunk = vec![b'a'; 8 * 1024];
            for _ in 0..10 {
                write_chunk(&mut sock, &chunk).await;
            }
            // Silence : le socket reste ouvert, le flux ne se termine jamais de lui-même.
            std::future::pending::<()>().await;
        });
        let mut config = kube::Config::new(format!("http://{addr}").parse().expect("uri du faux serveur"));
        config.default_retry = false;
        let client = DiagClient::new(kube_client_from(config), DiagConfig {
            max_bytes: 1_000,
            keep: Keep::Start,
            timeout: Duration::from_secs(3),
        });
        let started = std::time::Instant::now();
        let resp = client
            .get_item("tenant", "ns1", "inst", "agentlog")
            .await
            .expect("get_item doit revenir au plafond, pas au délai global");
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "retour avant le délai global : {:?}",
            started.elapsed()
        );
        assert!(resp.truncated, "dépassement : truncated: true");
        assert_eq!(resp.body, vec![b'a'; 1_000], "body = les premiers octets");
    }

    /// Scenario « dépassement du plafond sur un log, fin conservée » sur des TRAMES
    /// MULTIPLES : 416 KiB en 13 trames chunked de 32 KiB puis la trame terminale. Le flux
    /// dépend de sa position ('a'..'z' cyclés) pour prouver que c'est la FIN qui est gardée.
    /// Deux cas : `max_bytes` supérieur à la taille d'une trame (64 KiB) et INFÉRIEUR
    /// (4 KiB — la coupure tombe dans la trame, diag.sdd `Handles`).
    #[tokio::test(flavor = "multi_thread")]
    async fn trames_multiples_keep_end_derniers_octets_gardes() {
        let total = 13 * 32 * 1024;
        let stream: Vec<u8> = (0..total)
            .map(|i| b'a' + u8::try_from(i % 26).expect("modulo inférieur à 26"))
            .collect();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind du faux serveur brut");
        let addr = listener.local_addr().expect("adresse du faux serveur");
        let body = stream.clone();
        tokio::spawn(async move {
            // Une connexion par cas (deux appels get_item).
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let head =
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n";
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, head).await;
                for chunk in body.chunks(32 * 1024) {
                    write_chunk(&mut sock, chunk).await;
                }
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, b"0\r\n\r\n").await;
            }
        });
        let mut config = kube::Config::new(format!("http://{addr}").parse().expect("uri du faux serveur"));
        config.default_retry = false;
        for max_bytes in [64 * 1024, 4 * 1024] {
            let client = DiagClient::new(kube_client_from(config.clone()), DiagConfig {
                max_bytes,
                keep: Keep::End,
                ..DiagConfig::default()
            });
            let resp = client
                .get_item("tenant", "ns1", "inst", "agentlog")
                .await
                .expect("fin conservée");
            assert!(resp.truncated, "max_bytes={max_bytes} : dépassement du plafond");
            assert!(resp.body.len() <= max_bytes, "body borné par max_bytes");
            assert_eq!(
                resp.body,
                &stream[total - max_bytes..],
                "max_bytes={max_bytes} : body = les derniers octets exacts du flux"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « flux de petites trames, coupe amortie »
    // ══════════════════════════════════════════════════════════════════════

    /// Octets NON PÉRIODIQUES (LCG 64 bits) : toute fenêtre du flux est unique, un décalage
    /// de la fenêtre glissante ne peut donc pas passer inaperçu. ASCII imprimable : chaque
    /// position d'octet est une frontière UTF-8, les 1 000 derniers octets attendus par le
    /// Scenario commencent exactement sur une frontière de caractère.
    fn non_periodic_stream(len: usize) -> Vec<u8> {
        let mut state = 0x243F_6A88_85A3_08D3u64;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                0x20 + u8::try_from((state >> 33) & 0xFF).unwrap_or(0) % 0x5F
            })
            .collect()
    }

    /// Scenario « flux de petites trames, coupe amortie » : 100 000 octets non périodiques
    /// servis en trames de 7 octets, `max_bytes = 1_000`, `keep = End` — `truncated: true` et
    /// le corps égale EXACTEMENT les 1 000 derniers octets du flux. Second cas : un flux de
    /// 1 500 octets sous le même plafond — dépassé sans que le tampon n'atteigne 2 000,
    /// `truncated` doit valoir `true` quand même.
    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_flux_de_petites_trames_coupe_amortie() {
        let big = non_periodic_stream(100_000);
        let small = non_periodic_stream(1_500);
        let served_big = big.clone();
        let served_small = small.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind du faux serveur brut");
        let addr = listener.local_addr().expect("adresse du faux serveur");
        tokio::spawn(async move {
            // Une connexion par cas : le corps est servi en trames chunked de 7 octets,
            // puis la trame terminale.
            for body in [served_big, served_small] {
                let (mut sock, _) = listener.accept().await.expect("accept");
                let mut buf = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await;
                let head =
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ntransfer-encoding: chunked\r\n\r\n";
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, head).await;
                for chunk in body.chunks(7) {
                    write_chunk(&mut sock, chunk).await;
                }
                let _ = tokio::io::AsyncWriteExt::write_all(&mut sock, b"0\r\n\r\n").await;
            }
        });
        let mut config = kube::Config::new(format!("http://{addr}").parse().expect("uri du faux serveur"));
        config.default_retry = false;
        let client = DiagClient::new(kube_client_from(config), DiagConfig {
            max_bytes: 1_000,
            keep: Keep::End,
            ..DiagConfig::default()
        });
        let resp = client
            .get_item("tenant", "ns1", "inst", "agentlog")
            .await
            .expect("100 000 octets en trames de 7");
        assert!(resp.truncated, "dépassement : truncated: true");
        assert_eq!(
            resp.body,
            &big[big.len() - 1_000..],
            "body = exactement les 1 000 derniers octets du flux"
        );
        // 1 500 octets : plafond dépassé sans que le tampon n'atteigne 2 000.
        let resp = client
            .get_item("tenant", "ns1", "inst", "agentlog")
            .await
            .expect("1 500 octets en trames de 7");
        assert!(
            resp.truncated,
            "truncated dès que le flux total dépasse max, même sans que le tampon \
             n'atteigne 2 × max"
        );
        assert_eq!(
            resp.body,
            &small[small.len() - 1_000..],
            "body = les 1 000 derniers octets du flux"
        );
    }

    /// `push_tail` : tant que le tampon plus la trame tient dans `2 × max`, ajout sans coupe
    /// — la borne `2 × max` exacte est incluse dans « tient ».
    #[test]
    fn push_tail_sous_le_double_ajoute_sans_couper() {
        let max = 10;
        let mut kept = vec![1u8; 6];
        let data: Vec<u8> = (0..14u8).collect(); // 6 + 14 == 2 × max : la borne tient
        push_tail(&mut kept, &data, max);
        let mut expected = vec![1u8; 6];
        expected.extend_from_slice(&data);
        assert_eq!(kept, expected, "tampon + trame ≤ 2 × max : ajout intégral");
        assert_eq!(kept.len(), 20);
        // Strictement sous la borne : idem.
        let mut kept2 = vec![0u8; 3];
        push_tail(&mut kept2, &[7u8; 16], max); // 3 + 16 = 19 < 20
        assert_eq!(kept2.len(), 19);
        assert_eq!(&kept2[..3], &[0u8; 3], "rien n'est coupé");
        assert_eq!(&kept2[3..], &[7u8; 16]);
    }

    /// `push_tail` : au-delà de `2 × max`, ne conserve que les `max` derniers octets de
    /// (kept + data).
    #[test]
    fn push_tail_au_dela_du_double_ramene_aux_max_derniers_octets() {
        let max = 10;
        let mut kept: Vec<u8> = (1..=6).collect();
        let data: Vec<u8> = (11..20).collect(); // 6 + 9 = 15 ≤ 20 : ajout
        push_tail(&mut kept, &data, max);
        assert_eq!(kept.len(), 15);
        let data2: Vec<u8> = (21..30).collect(); // 15 + 9 = 24 > 20 : coupe
        push_tail(&mut kept, &data2, max);
        let mut concat = vec![1u8, 2, 3, 4, 5, 6, 11, 12, 13, 14, 15, 16, 17, 18, 19];
        concat.extend_from_slice(&data2);
        assert_eq!(
            kept,
            concat[concat.len() - max..],
            "au-delà : les max derniers octets de (kept + data)"
        );
        assert_eq!(kept.len(), max);
    }

    /// `push_tail` : même sur une trame isolée plus grande que `2 × max`, le tampon ne
    /// dépasse jamais `2 × max` — seule sa queue est copiée.
    #[test]
    fn push_tail_trame_isolee_plus_grande_que_le_double_ne_copie_que_sa_queue() {
        let max = 10;
        let mut kept = vec![1u8; 6];
        let data: Vec<u8> = vec![0xA5; 40]; // 40 > 2 × max
        push_tail(&mut kept, &data, max);
        assert_eq!(kept, vec![0xA5; 10], "seule la queue de la trame est conservée");
        assert!(kept.len() <= 2 * max, "le tampon ne dépasse jamais 2 × max");
    }

    /// `push_tail` alimenté en trames de 7 octets : invariant du tampon glissant — toujours
    /// borné à `2 × max`, toujours un suffixe du flux lu.
    #[test]
    fn push_tail_flux_de_petites_trames_tampon_jamais_plus_grand_que_le_double() {
        let max = 10;
        let stream = non_periodic_stream(3_000);
        let mut kept: Vec<u8> = Vec::new();
        let mut seen = 0usize;
        for frame in stream.chunks(7) {
            push_tail(&mut kept, frame, max);
            seen += frame.len();
            assert!(kept.len() <= 2 * max, "tampon borné à 2 × max");
            assert_eq!(
                kept,
                &stream[seen - kept.len()..seen],
                "le tampon est toujours un suffixe du flux lu jusqu'ici"
            );
        }
        assert!(
            kept.len() >= max,
            "flux dépassant max : le tampon vaut au moins max"
        );
        assert_eq!(kept, &stream[stream.len() - kept.len()..]);
    }

    /// Must « N'exprimer AUCUN jeton ni URL … dans un Debug » : le `Debug` de `DiagClient`
    /// est écrit à la main — `<opaque>` et la config, ni l'URI du serveur ni aucun en-tête.
    #[tokio::test(flavor = "multi_thread")]
    async fn debug_du_diag_client_opaque_sans_url_ni_en_tete() {
        let server = MockServer::start().await;
        let client = DiagClient::new(kube_client(&server, false), DiagConfig {
            max_bytes: 4_096,
            ..DiagConfig::default()
        });
        let uri = server.uri().clone();
        for shown in [format!("{client:?}"), format!("{client:#?}")] {
            assert!(shown.contains("DiagClient"), "type montré : {shown}");
            assert!(shown.contains("<opaque>"), "client opaque : {shown}");
            assert!(shown.contains("4096"), "la config est montrée : {shown}");
            assert!(!shown.contains(&uri), "fuite de l'URI dans {shown}");
            assert!(!shown.contains("127.0.0.1"), "fuite de l'hôte dans {shown}");
            assert!(
                !shown.to_ascii_lowercase().contains("authorization"),
                "aucun en-tête d'authentification ne fuit : {shown}"
            );
        }
    }

    /// Must « Mapper EXPLICITEMENT… borné à 512 caractères » : le relais du `message` d'un
    /// `Status` kube-apiserver compte des CARACTÈRES, pas des octets — un message
    /// multi-octets de plus de 512 caractères ne coupe jamais au milieu d'un caractère.
    #[tokio::test(flavor = "multi_thread")]
    async fn relais_status_borne_512_caracteres_multioctets() {
        let server = MockServer::start().await;
        // 900 caractères multi-octets : «é» (2 octets) et «😀» (4 octets).
        let sent: String = "é😀".repeat(450);
        assert_eq!(sent.chars().count(), 900);
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403).set_body_raw(
                json!({ "apiVersion": "v1", "kind": "Status", "message": sent }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        let client = diag_client(&server);
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("refus du kube-apiserver");
        match &err {
            crate::Error::Diag(DiagError::Unauthorized { status, message }) => {
                assert_eq!(*status, 403);
                assert_eq!(message.chars().count(), 512, "borné à 512 caractères");
                let expected: String = "é😀".repeat(256);
                assert_eq!(
                    message, &expected,
                    "préfixe de 512 CARACTÈRES, sans coupure au milieu d'un caractère"
                );
                assert!(std::str::from_utf8(message.as_bytes()).is_ok());
            }
            other => panic!("Unauthorized attendu, rendu : {other:?}"),
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « deux clients, deux jetons, une base »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn bearer_deux_clients_deux_jetons_une_base() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
            .mount(&server)
            .await;
        install_provider_once();
        let base = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        // La base garde le défaut de kube (`default_retry = true`) : la copie forcée à `false`
        // par `bearer_client` ne doit jamais toucher la base.
        let retry_base = base.default_retry;
        let client_a = DiagClient::new(
            bearer_client(&base, "tok-A").expect("client A"),
            DiagConfig::default(),
        );
        let client_b = DiagClient::new(
            bearer_client(&base, "tok-B").expect("client B"),
            DiagConfig::default(),
        );
        // Appels entrelacés : jamais l'inverse ni les deux.
        for _ in 0..2 {
            client_a
                .get_item("tenant", "ns1", "inst", "state")
                .await
                .expect("requête du client A");
            client_b
                .get_item("tenant", "ns1", "inst", "state")
                .await
                .expect("requête du client B");
        }
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 4, "quatre requêtes, une par appel");
        let auths: Vec<&str> = requests
            .iter()
            .map(|request| {
                request
                    .headers
                    .get(http::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or("")
            })
            .collect();
        assert_eq!(
            auths,
            ["Bearer tok-A", "Bearer tok-B", "Bearer tok-A", "Bearer tok-B"],
            "chaque client porte SON jeton, dans l'ordre des appels entrelacés"
        );
        // La base n'est pas modifiée : ni retry, ni auth.
        assert_eq!(base.default_retry, retry_base, "la base garde son retry");
        assert!(base.auth_info.token.is_none(), "la base n'a pas gagné de jeton");
        assert!(
            base.auth_info.username.is_none() && base.auth_info.password.is_none(),
            "la base n'a pas gagné d'identité"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « aucune identité de la base ne subsiste »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn bearer_aucune_identite_de_la_base_ne_subsiste() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
            .mount(&server)
            .await;
        install_provider_once();
        // Fichier temporaire portant un AUTRE jeton (la base y réfère par `token_file`).
        let dir = tempfile::tempdir().expect("répertoire temporaire");
        let token_file = dir.path().join("token");
        std::fs::write(&token_file, "TOKEN-FILE-SECRET").expect("fichier de jeton");
        let mut base = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        base.auth_info = kube::config::AuthInfo {
            username: Some("user-base".to_string()),
            password: Some(secrecy::SecretString::new("pass-base".into())),
            token: Some(secrecy::SecretString::new("token-base".into())),
            token_file: Some(token_file.to_str().expect("chemin UTF-8").to_string()),
            client_certificate_data: Some("CERT-BASE-DATA".to_string()),
            client_key_data: Some(secrecy::SecretString::new("KEY-BASE".into())),
            exec: Some(kube::config::ExecConfig {
                command: Some("/bin/false".to_string()),
                ..kube::config::ExecConfig::default()
            }),
            ..kube::config::AuthInfo::default()
        };
        let client = DiagClient::new(
            bearer_client(&base, "tok-U").expect("client"),
            DiagConfig::default(),
        );
        client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect("requête nominale");
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(
            request
                .headers
                .get_all(http::header::AUTHORIZATION)
                .into_iter()
                .count(),
            1,
            "un seul en-tête d'authentification"
        );
        assert_eq!(
            request
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer tok-U"),
            "seul le jeton de l'utilisateur atteint le serveur"
        );
        // Rien du fichier ni d'aucun secret de la base n'apparaît dans la requête.
        let mut surface = String::from_utf8_lossy(&request.body).into_owned();
        for (_, value) in &request.headers {
            surface.push_str(value.to_str().unwrap_or(""));
        }
        surface.push_str(request.url.as_str());
        for needle in [
            "TOKEN-FILE-SECRET",
            "token-base",
            "user-base",
            "pass-base",
            "CERT-BASE-DATA",
            "KEY-BASE",
            "/bin/false",
        ] {
            assert!(
                !surface.contains(needle),
                "fuite {needle:?} dans la requête reçue"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « les en-têtes d'identité de la base sont vidés »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn bearer_en_tetes_identite_de_la_base_vides() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
            .mount(&server)
            .await;
        install_provider_once();
        let mut base = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        // En-têtes envoyés à CHAQUE requête de la base : trois identités possibles qui
        // survivraient au remplacement d'`auth_info` sans vidage explicite.
        base.headers = vec![
            (
                http::header::HeaderName::from_static("impersonate-user"),
                http::HeaderValue::from_static("admin"),
            ),
            (
                http::header::HeaderName::from_static("x-remote-user"),
                http::HeaderValue::from_static("root"),
            ),
            (
                http::header::AUTHORIZATION,
                http::HeaderValue::from_static("Bearer base-secret"),
            ),
        ];
        let client = DiagClient::new(
            bearer_client(&base, "tok-U").expect("client"),
            DiagConfig::default(),
        );
        client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect("requête nominale");
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(
            request
                .headers
                .get(http::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer tok-U"),
            "seul le jeton de l'utilisateur atteint le serveur"
        );
        assert!(
            request.headers.get("impersonate-user").is_none(),
            "Impersonate-User de la base ne survit pas au remplacement d'auth_info"
        );
        assert!(
            request.headers.get("x-remote-user").is_none(),
            "X-Remote-User de la base ne survit pas au remplacement d'auth_info"
        );
        // Aucun des trois secrets de la base nulle part dans la requête (en-têtes + corps).
        let mut surface = String::from_utf8_lossy(&request.body).into_owned();
        for (_, value) in &request.headers {
            surface.push_str(value.to_str().unwrap_or(""));
        }
        for needle in ["admin", "root", "base-secret"] {
            assert!(
                !surface.contains(needle),
                "fuite {needle:?} dans la requête reçue"
            );
        }
        // Le vidage porte sur la COPIE : la base garde ses trois en-têtes intacts.
        assert_eq!(base.headers.len(), 3, "la base garde ses trois en-têtes");
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « bearer_client coupe le retry sur sa copie »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn bearer_coupe_le_retry_sur_sa_copie() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        install_provider_once();
        let mut base = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        base.default_retry = true;
        let client = DiagClient::new(bearer_client(&base, "tok").expect("client"), DiagConfig {
            timeout: Duration::from_secs(2),
            ..DiagConfig::default()
        });
        let err = client
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("503 permanent sur un client sans retry");
        assert!(
            is_client_diag(&err, "DIAGC-003"),
            "Unavailable attendu — le retry de la base ne s'applique pas à la copie : rendu {err}"
        );
        assert!(
            base.default_retry,
            "la base garde default_retry = true : la copie seule a été coupée"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « jeton vide refusé »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn bearer_jeton_vide_refuse() {
        let server = MockServer::start().await;
        install_provider_once();
        let base = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        // `kube::Client` n'implémente pas `Debug` : pas d'`expect_err`, appariement explicite.
        let err = match bearer_client(&base, "") {
            Ok(_client) => panic!("jeton vide : aucun client ne doit être construit"),
            Err(err) => err,
        };
        match &err {
            crate::Error::Diag(DiagError::InvalidInput(_)) => {}
            other => panic!("InvalidInput attendu, rendu : {other:?}"),
        }
        assert!(
            err.to_string().contains("DIAGC-001"),
            "code client stable, rendu : {err}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Scenario « jeton absent de toute sortie »
    // ══════════════════════════════════════════════════════════════════════

    #[tokio::test(flavor = "multi_thread")]
    async fn bearer_jeton_absent_de_toute_sortie() {
        const SECRET: &str = "SECRET-TOKEN-123";
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_of("s-ok", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("s-unauth", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(401))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("s-server", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(403).set_body_raw(
                json!({ "code": "DIAG-001", "message": "refusé" }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(path_of("s-timeout", "tenantinstances", "inst", "state")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("phase: Running\n", "application/yaml")
                    .set_delay(Duration::from_secs(5)),
            )
            .mount(&server)
            .await;
        install_provider_once();
        let base = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        let client = DiagClient::new(
            bearer_client(&base, SECRET).expect("client au jeton secret"),
            DiagConfig {
                timeout: Duration::from_millis(200),
                ..DiagConfig::default()
            },
        );
        // DiagClient (Debug écrit à la main) et sa DiagConfig.
        let mut shown = vec![
            format!("{client:?}"),
            format!("{client:#?}"),
            format!("{:?}", client.config),
        ];
        // DiagResponse d'une lecture nominale.
        let resp = client
            .get_item("tenant", "s-ok", "inst", "state")
            .await
            .expect("lecture nominale");
        shown.push(format!("{resp:?}"));
        shown.push(format!("{resp:#?}"));
        // Les quatre variantes d'erreur du Scenario, chacune depuis son source.
        let err = client
            .get_item("tenant", "s-unauth", "inst", "state")
            .await
            .expect_err("401 d'apiserver");
        shown.push(err.to_string());
        shown.push(format!("{err:?}"));
        let err = client
            .get_item("tenant", "s-timeout", "inst", "state")
            .await
            .expect_err("délai dépassé");
        shown.push(err.to_string());
        shown.push(format!("{err:?}"));
        let err = client
            .get_item("tenant", "s-server", "inst", "state")
            .await
            .expect_err("refus du serveur de diagnostic");
        shown.push(err.to_string());
        shown.push(format!("{err:?}"));
        // Unreachable : port fermé, jeton secret dans la base de même.
        let closed = kube::Config::new("https://127.0.0.1:1".parse().expect("uri du port fermé"));
        let client_closed = DiagClient::new(
            bearer_client(&closed, SECRET).expect("client au jeton secret"),
            DiagConfig::default(),
        );
        let err = client_closed
            .get_item("tenant", "ns1", "inst", "state")
            .await
            .expect_err("source injoignable");
        shown.push(err.to_string());
        shown.push(format!("{err:?}"));
        for output in &shown {
            assert!(
                !output.contains(SECRET),
                "fuite du jeton dans une sortie : {output}"
            );
        }
    }

    // ══════════════════════════════════════════════════════════════════════
    // Handles « Runtime tokio absent » : test SYNCHRONE, sans runtime courant
    // ══════════════════════════════════════════════════════════════════════

    #[test]
    fn bearer_hors_runtime_erreur_autre_sans_panique() {
        // #[test] simple : aucun runtime tokio sur ce fil — `Handle::try_current` échoue.
        let base = kube::Config::new("https://127.0.0.1:6443".parse().expect("uri du cluster fictif"));
        let err = match bearer_client(&base, "tok-hors-runtime") {
            Ok(_client) => panic!("pas de runtime : aucun client ne doit être construit"),
            Err(err) => err,
        };
        match &err {
            crate::Error::Other(message) => {
                assert!(
                    message.contains("runtime"),
                    "message fixe évoquant le runtime absent, rendu : {message}"
                );
            }
            other => panic!("Error::Other attendu, rendu : {other:?}"),
        }
        assert!(
            !err.to_string().contains("tok-hors-runtime"),
            "le jeton n'apparaît pas dans le message : {err}"
        );
    }

    // ══════════════════════════════════════════════════════════════════════
    // Face script — module Rhai (diag.sdd, `Must` « Exposer à la face script »)
    // ══════════════════════════════════════════════════════════════════════

    #[cfg(feature = "rhai")]
    fn diag_engine(module: Module) -> Engine {
        let mut engine = Engine::new();
        engine.register_static_module("diag", module.into());
        engine
    }

    // ── Scenario « module Rhai, forme de la map » ──

    #[cfg(feature = "rhai")]
    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_module_rhai_forme_de_la_map() {
        let server = MockServer::start().await;
        // `state` : YAML caviardant (en-tête X-Diag-Redactions), lu en entier.
        Mock::given(method("GET"))
            .and(path(path_of("ns1", "tenantinstances", "inst", "state")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw("phase: Running\nreplicas: 2\n", "application/yaml")
                    .append_header("X-Diag-Redactions", "distinct=3;occurrences=17"),
            )
            .mount(&server)
            .await;
        // `clusterinfo` : JSON, l'un des trois items non caviardants (pas d'en-tête).
        Mock::given(method("GET"))
            .and(path(path_of("ns1", "tenantinstances", "inst", "clusterinfo")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("{\"cluster\":\"c\"}", "application/json"))
            .mount(&server)
            .await;
        let engine = &mut diag_engine(diag_module(diag_client(&server)));
        // YAML : content_type, redactions #{ distinct, occurrences }, truncated, data = la map
        // de la conversion YAML, body en texte.
        let out = engine
            .eval::<Dynamic>(
                "let r = diag::get_item(\"tenant\", \"ns1\", \"inst\", \"state\"); \
                 r.content_type == \"application/yaml\" \
                 && r.redactions.distinct == 3 && r.redactions.occurrences == 17 \
                 && r.truncated == false \
                 && r.data.phase == \"Running\" && r.data.replicas == 2 \
                 && r.body.contains(\"phase: Running\")",
            )
            .expect("forme de la map pour un item YAML caviardant");
        assert!(
            out.cast::<bool>(),
            "sortie {{ body, content_type, redactions, truncated, data }}"
        );
        // JSON : data = la map JSON, redactions vaut () sans en-tête.
        let out = engine
            .eval::<Dynamic>(
                "let r = diag::get_item(\"tenant\", \"ns1\", \"inst\", \"clusterinfo\"); \
                 r.content_type == \"application/json\" && r.redactions == () \
                 && r.truncated == false && r.data.cluster == \"c\"",
            )
            .expect("forme de la map pour un item JSON");
        assert!(
            out.cast::<bool>(),
            "redactions: () sans en-tête, data = la map JSON"
        );
    }

    // ── Scenario « module Rhai, erreur de script avec code » ──

    #[cfg(feature = "rhai")]
    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_module_rhai_erreur_de_script_avec_code() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(path_of("ns-err", "tenantinstances", "inst", "state")))
            .respond_with(ResponseTemplate::new(404).set_body_raw(
                json!({ "code": "DIAG-002", "message": "instance absente" }).to_string(),
                "application/json",
            ))
            .mount(&server)
            .await;
        let engine = &mut diag_engine(diag_module(diag_client(&server)));
        // Refus local (kind inconnu) : DIAGC-001, aucune requête.
        let err = engine
            .eval::<Dynamic>("diag::get_item(\"pods\", \"ns1\", \"inst\", \"state\")")
            .expect_err("kind inconnu : échec de script");
        assert!(
            err.to_string().contains("DIAGC-001"),
            "code client dans le message : {err}"
        );
        // Erreur du serveur : DIAG-002, code conservé.
        let err = engine
            .eval::<Dynamic>("diag::get_item(\"tenant\", \"ns-err\", \"inst\", \"state\")")
            .expect_err("DIAG-002 du serveur : échec de script");
        assert!(
            err.to_string().contains("DIAG-002"),
            "code serveur dans le message : {err}"
        );
        let requests = server.received_requests().await.expect("requêtes reçues");
        assert_eq!(
            requests.len(),
            1,
            "seule la requête du DIAG-002 est partie : le refus local n'a rien envoyé"
        );
    }

    // ── Scenario « le script n'a aucun accès au client ni à la config » ──

    #[cfg(feature = "rhai")]
    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_module_rhai_aucun_acces_au_client_ni_a_la_config() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("phase: Running\n", "application/yaml"))
            .mount(&server)
            .await;
        let engine = &mut diag_engine(diag_module(diag_client(&server)));
        // Aucun getter : le script ne passe que kind, namespace, name, item.
        for getter in ["client", "config", "token", "url"] {
            let err = engine
                .eval::<Dynamic>(&format!("diag::{getter}()"))
                .expect_err("aucun accès à la configuration depuis le script");
            assert!(
                err.to_string().contains("Function"),
                "fonction inconnue attendue : {err}"
            );
        }
        // get_item n'accepte pas d'argument d'en-tête ni de chemin : quatre chaînes, rien d'autre.
        let err = engine
            .eval::<Dynamic>("diag::get_item(\"tenant\", \"ns1\", \"inst\", \"state\", \"/extra\")")
            .expect_err("un cinquième argument est refusé");
        assert!(
            err.to_string().contains("get_item"),
            "l'erreur nomme la fonction : {err}"
        );
        // Introspection (feature metadata) : exactement UNE fonction, `get_item`. Sans la
        // feature, rhai n'expose aucune API publique d'énumération d'un Module (iter_fn est
        // pub(crate)) : le verrou de dénombrement vit sous metadata, les appels inconnus
        // ci-dessus couvrent tous les graphes.
        #[cfg(feature = "metadata")]
        {
            let noms: Vec<String> =
                engine.collect_fn_metadata(None, |f| Some(f.metadata.name.to_string()), false);
            assert_eq!(
                noms,
                vec!["get_item".to_string()],
                "le module n'expose que get_item"
            );
        }
    }

    // ── Scenario « fonctions documentées sous metadata (diag) » ──

    #[cfg(feature = "metadata")]
    #[tokio::test(flavor = "multi_thread")]
    async fn scenario_fonctions_documentees_sous_metadata() {
        // Le client ne sert aucune requête ici : l'adresse n'est jamais touchée. La construction
        // d'un `kube::Client` exige un runtime tokio (d'où le `#[tokio::test]`).
        let config = kube::Config::new("http://127.0.0.1:1".parse().expect("uri du port mort"));
        let module = diag_module(DiagClient::new(kube_client_from(config), DiagConfig::default()));
        let engine = diag_engine(module);
        let documentees: Vec<(String, Vec<String>, usize, String)> = engine.collect_fn_metadata(
            None,
            |f| {
                Some((
                    f.metadata.name.to_string(),
                    f.metadata.params_info.iter().map(ToString::to_string).collect(),
                    f.metadata.comments.len(),
                    f.metadata.return_type.to_string(),
                ))
            },
            false,
        );
        let entree = documentees
            .iter()
            .find(|(n, ..)| n == "get_item")
            .unwrap_or_else(|| panic!("get_item absente des métadonnées : {documentees:?}"));
        assert!(entree.2 > 0, "get_item doit porter un commentaire /// non vide");
        let joints = entree.1.join(",");
        for param in ["kind", "namespace", "name", "item"] {
            assert!(
                joints.contains(param),
                "get_item doit nommer ses paramètres ({param}) : {joints}"
            );
        }
        assert_eq!(entree.3, "map", "get_item doit nommer son type de retour");
    }
}
