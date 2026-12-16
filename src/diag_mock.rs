//! Fixture-driven test double of the `diag` host module (issue vynil-org/vynil-core#70).
//!
//! [`crate::diag_mock::diag_mock_module`] serves the very script function of
//! [`crate::diag::diag_module`] — same name (`get_item`), same local validations, same
//! normalized output shape — from fixtures instead of a server: no network, no `tokio`, no
//! `kube`. A script written against the real module runs unmodified under this one; a query
//! without a matching fixture fails as `DIAG-002`, like the server for an absent instance.

use std::sync::Arc;

use rhai::Module;

use crate::diag::{Backend, DiagError, DiagResponse, MockEntry, normalize_kind, set_get_item_fn};

/// One fixture entry: the instance the entry matches and the outcome served for it. The
/// `kind` accepts the SHORT or PLURAL form (`tenant` or `tenantinstances`, `service` or
/// `serviceinstances`, `system` or `systeminstances`) and is normalized to the plural form at
/// construction, exactly like the kind of a script call; the comparison is then exact — the
/// `namespace`, `name` and `item` verbatim. A kind that is neither short nor a valid plural
/// never matches any query.
#[derive(Clone, Debug)]
pub struct DiagFixture {
    /// Kind of the matched query, in the short form (`tenant`, `service`, `system`) or the
    /// plural one (`tenantinstances`, `serviceinstances`, `systeminstances`); normalized at
    /// construction, like the script's kind.
    pub kind: String,
    /// Namespace of the matched query.
    pub namespace: String,
    /// Name of the matched query.
    pub name: String,
    /// Item of the matched query.
    pub item: String,
    /// Outcome served when a script queries the matching instance: an `Err` is rendered
    /// as-is, an `Ok` becomes the usual `{ body, content_type, redactions, truncated, data }`
    /// script map.
    pub outcome: Result<DiagResponse, DiagError>,
}

/// Host-module double of [`crate::diag::diag_module`]: the same script function, answering
/// from `fixtures` against the local validations of the kernel. Unknown kinds, unknown items
/// and invalid names or namespaces fail as `DIAGC-001` WITHOUT consulting any fixture; a
/// valid query without a matching fixture fails as `DIAG-002` (`Server`,
/// `InstanceNotFound`). No network, no `tokio` and no `kube` are ever touched.
#[must_use]
pub fn diag_mock_module(fixtures: Vec<DiagFixture>) -> Module {
    let entries = Arc::new(
        fixtures
            .into_iter()
            .map(|fixture| {
                // Le `kind` de la fixture est normalisé avec la MÊME fonction que celle du
                // noyau (celle de `validate_inputs`), à la construction : formes courtes et
                // plurielles des deux côtés (diag.sdd, `Must` « Servir le double »). Un kind
                // invalide est laissé tel quel : il ne matche AUCUNE requête (le kind du
                // script est toujours normalisé), sans panique ni erreur de construction.
                let kind = normalize_kind(&fixture.kind)
                    .unwrap_or(fixture.kind.as_str())
                    .to_string();
                MockEntry {
                    kind,
                    namespace: fixture.namespace,
                    name: fixture.name,
                    item: fixture.item,
                    outcome: fixture.outcome,
                }
            })
            .collect::<Vec<_>>(),
    );
    let mut module = Module::new();
    set_get_item_fn(&mut module, Backend::Mock(entries));
    module
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diag::{ContentType, DiagClient, DiagConfig, Redactions, ServerCode, diag_module};
    use rhai::{Dynamic, Engine};
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    const PREFIX: &str = "/apis/admin.vynil.solidite.fr/v1/namespaces";
    const LOG: &str = "log ligne 1\nlog ligne 2\n";
    const CLUSTER_JSON: &str = "{\"cluster\":\"c\",\"n\":2}";
    const STATE_YAML: &str = "cluster: c\nn: 2\n";

    /// Même installation du provider TLS de processus que les tests de `diag.rs` : sous
    /// `--all-features` plusieurs providers rustls sont compilés et `kube::Client::try_from`
    /// panique tant qu'aucun n'est installé (diag.sdd, `Handles`). Contrainte de l'hôte —
    /// jamais de code de production.
    fn install_provider_once() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }

    fn diag_client(server: &MockServer) -> DiagClient {
        install_provider_once();
        let mut config = kube::Config::new(server.uri().parse().expect("uri du faux serveur"));
        config.default_retry = false;
        DiagClient::new(
            kube::Client::try_from(config).expect("client kube de test"),
            DiagConfig::default(),
        )
    }

    /// Réponse miroir d'un `200 text/plain` caviardant sur le corps `LOG`.
    fn response(body: &[u8]) -> DiagResponse {
        DiagResponse {
            body: body.to_vec(),
            content_type: ContentType::Text,
            redactions: Some(Redactions {
                distinct: 5,
                occurrences: 9,
            }),
            truncated: false,
            data: None,
        }
    }

    fn fixture(
        kind: &str,
        namespace: &str,
        name: &str,
        item: &str,
        outcome: Result<DiagResponse, DiagError>,
    ) -> DiagFixture {
        DiagFixture {
            kind: kind.to_string(),
            namespace: namespace.to_string(),
            name: name.to_string(),
            item: item.to_string(),
            outcome,
        }
    }

    fn eval(module: Module, source: &str) -> Result<Dynamic, Box<rhai::EvalAltResult>> {
        let mut engine = Engine::new();
        engine.register_static_module("diag", module.into());
        engine.eval(source)
    }

    /// Forme normalisée et profonde d'une sortie de script : mêmes clés, mêmes types et
    /// mêmes valeurs scalaires donnent la même chaîne. Sert à comparer le réel et le double.
    fn shape(value: &Dynamic) -> String {
        if value.is_unit() {
            return "()".to_string();
        }
        if let Some(map) = value.clone().try_cast::<rhai::Map>() {
            let mut parts: Vec<String> = map
                .iter()
                .map(|(key, item)| format!("{key}={}", shape(item)))
                .collect();
            parts.sort();
            return format!("#{{{}}}", parts.join(","));
        }
        if let Some(text) = value.clone().try_cast::<rhai::ImmutableString>() {
            return format!("{text:?}");
        }
        if let Some(flag) = value.clone().try_cast::<bool>() {
            return flag.to_string();
        }
        if let Some(number) = value.clone().try_cast::<i64>() {
            return number.to_string();
        }
        format!("<{}>", value.type_name())
    }

    // ── Scenario « même script sous le vrai module et sous le mock » ──

    #[tokio::test(flavor = "multi_thread")]
    async fn meme_script_sous_le_vrai_module_et_sous_le_mock() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{PREFIX}/ns1/tenantinstances/inst/agentlog")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(LOG, "text/plain")
                    .append_header("X-Diag-Redactions", "distinct=5;occurrences=9"),
            )
            .mount(&server)
            .await;
        // Le script, écrit UNE seule fois, tourne sous les deux modules sans modification.
        let script = "diag::get_item(\"tenant\", \"ns1\", \"inst\", \"agentlog\")";
        let live = eval(diag_module(diag_client(&server)), script)
            .expect("réponse du faux apiserver sous le module réel");
        let mocked = eval(
            diag_mock_module(vec![fixture(
                "tenantinstances",
                "ns1",
                "inst",
                "agentlog",
                Ok(response(LOG.as_bytes())),
            )]),
            script,
        )
        .expect("réponse de la fixture sous le double");
        assert_eq!(
            shape(&live),
            shape(&mocked),
            "mêmes clés, mêmes types et mêmes valeurs de la map : {:?}",
            shape(&live)
        );
        // La forme est celle de `response_to_map` : cinq clés, dont `data` vaut ().
        let map = mocked.cast::<rhai::Map>();
        for key in ["body", "content_type", "redactions", "truncated", "data"] {
            assert!(map.contains_key(key), "clé {key:?} présente : {map:?}");
        }
        assert_eq!(map.len(), 5, "cinq clés et rien d'autre");
    }

    // ── Scenario « même script sous le vrai module et sous le mock », item `Json` ──

    #[tokio::test(flavor = "multi_thread")]
    async fn parite_item_json_clusterinfo_reel_et_mock() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{PREFIX}/ns1/tenantinstances/inst/clusterinfo")))
            .respond_with(ResponseTemplate::new(200).set_body_raw(CLUSTER_JSON, "application/json"))
            .mount(&server)
            .await;
        // Le script, écrit UNE seule fois, tourne sous les deux modules sans modification.
        let script = "diag::get_item(\"tenant\", \"ns1\", \"inst\", \"clusterinfo\")";
        let live = eval(diag_module(diag_client(&server)), script)
            .expect("réponse du faux apiserver sous le module réel");
        // Fixture portée par EXACTEMENT les champs que le noyau produirait pour la même
        // réponse HTTP : octets bruts du corps, type `Json`, aucune caviardure (l'item
        // `clusterinfo` n'a pas d'en-tête `X-Diag-Redactions`), `data` la vue structurée.
        let mocked = eval(
            diag_mock_module(vec![fixture(
                "tenantinstances",
                "ns1",
                "inst",
                "clusterinfo",
                Ok(DiagResponse {
                    body: CLUSTER_JSON.as_bytes().to_vec(),
                    content_type: ContentType::Json,
                    redactions: None,
                    truncated: false,
                    data: Some(serde_json::json!({ "cluster": "c", "n": 2 })),
                }),
            )]),
            script,
        )
        .expect("réponse de la fixture sous le double");
        assert_eq!(
            shape(&live),
            shape(&mocked),
            "mêmes clés, mêmes types et mêmes valeurs de la map : {:?}",
            shape(&live)
        );
        // Non-vacuité de la parité : la forme attendue CLOUUE le contenu — `data` est la
        // map JSON convertie (jamais `()`), `redactions` vaut `()` pour un item non
        // caviardant. Une régression de `response_to_map` casse cette assertion même si
        // les deux chemins se cassent de la MÊME façon.
        assert_eq!(
            shape(&live),
            format!(
                "#{{body={CLUSTER_JSON:?},content_type=\"application/json\",data=#{{cluster=\"c\",n=2}},redactions=(),truncated=false}}"
            ),
            "forme complète attendue pour un item Json sans caviardure"
        );
    }

    // ── Scenario « même script sous le vrai module et sous le mock », item `Yaml` ──

    #[tokio::test(flavor = "multi_thread")]
    async fn parite_item_yaml_state_reel_et_mock() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{PREFIX}/ns1/tenantinstances/inst/state")))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_raw(STATE_YAML, "application/yaml")
                    .append_header("X-Diag-Redactions", "distinct=3;occurrences=17"),
            )
            .mount(&server)
            .await;
        let script = "diag::get_item(\"tenant\", \"ns1\", \"inst\", \"state\")";
        let live = eval(diag_module(diag_client(&server)), script)
            .expect("réponse du faux apiserver sous le module réel");
        // Fixture portée par EXACTEMENT les champs que le noyau produirait pour la même
        // réponse HTTP : octets bruts, type `Yaml`, `redactions` lues de l'en-tête, `data`
        // la conversion JSON du YAML.
        let mocked = eval(
            diag_mock_module(vec![fixture(
                "tenantinstances",
                "ns1",
                "inst",
                "state",
                Ok(DiagResponse {
                    body: STATE_YAML.as_bytes().to_vec(),
                    content_type: ContentType::Yaml,
                    redactions: Some(Redactions {
                        distinct: 3,
                        occurrences: 17,
                    }),
                    truncated: false,
                    data: Some(serde_json::json!({ "cluster": "c", "n": 2 })),
                }),
            )]),
            script,
        )
        .expect("réponse de la fixture sous le double");
        assert_eq!(
            shape(&live),
            shape(&mocked),
            "mêmes clés, mêmes types et mêmes valeurs de la map : {:?}",
            shape(&live)
        );
        // Non-vacuité : la forme attendue CLOUUE `data` (map YAML convertie, jamais `()`)
        // et `redactions` (`#{distinct, occurrences}` lus de l'en-tête, jamais `()`).
        assert_eq!(
            shape(&live),
            format!(
                "#{{body={STATE_YAML:?},content_type=\"application/yaml\",data=#{{cluster=\"c\",n=2}},redactions=#{{distinct=3,occurrences=17}},truncated=false}}"
            ),
            "forme complète attendue pour un item Yaml caviardant"
        );
    }

    // ── Scenario « même script sous le vrai module et sous le mock », corps vide ──

    #[tokio::test(flavor = "multi_thread")]
    async fn parite_corps_vide_reel_et_mock() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!("{PREFIX}/ns1/tenantinstances/inst/agentlog")))
            .respond_with(ResponseTemplate::new(200).set_body_raw("", "text/plain"))
            .mount(&server)
            .await;
        let script = "diag::get_item(\"tenant\", \"ns1\", \"inst\", \"agentlog\")";
        let live = eval(diag_module(diag_client(&server)), script)
            .expect("réponse du faux apiserver sous le module réel");
        // Un corps vide en 2xx : `body` vide, `truncated: false`, `data: ()` (diag.sdd,
        // `Handles`) — la fixture porte exactement ces champs.
        let mocked = eval(
            diag_mock_module(vec![fixture(
                "tenantinstances",
                "ns1",
                "inst",
                "agentlog",
                Ok(DiagResponse {
                    body: Vec::new(),
                    content_type: ContentType::Text,
                    redactions: None,
                    truncated: false,
                    data: None,
                }),
            )]),
            script,
        )
        .expect("réponse de la fixture sous le double");
        assert_eq!(
            shape(&live),
            shape(&mocked),
            "mêmes clés, mêmes types et mêmes valeurs de la map : {:?}",
            shape(&live)
        );
        // Non-vacuité : la forme attendue CLOUUE `body: ""`, `truncated: false` et
        // `data: ()` — une régression de `response_to_map` les casse même si les deux
        // chemins se cassent de la MÊME façon.
        assert_eq!(
            shape(&live),
            "#{body=\"\",content_type=\"text/plain\",data=(),redactions=(),truncated=false}",
            "forme complète attendue pour un corps vide"
        );
    }

    // ── Scenario « fixture du mock en forme courte ou plurielle » ──

    #[test]
    fn fixture_du_mock_en_forme_courte_ou_plurielle() {
        // Une fixture en forme COURTE (`tenant`) et une en forme PLURIELLE
        // (`serviceinstances`) : le `kind` de la fixture est normalisé comme celui du
        // script (même fonction que le noyau), donc les DEUX sont servies.
        let fixtures = vec![
            fixture("tenant", "ns1", "inst", "state", Ok(response(b"du tenant"))),
            fixture(
                "serviceinstances",
                "ns1",
                "inst",
                "state",
                Ok(response(b"du service")),
            ),
        ];
        let module = diag_mock_module(fixtures);
        let result = eval(
            module,
            concat!(
                "let a = diag::get_item(\"tenant\", \"ns1\", \"inst\", \"state\");",
                "let b = diag::get_item(\"service\", \"ns1\", \"inst\", \"state\");",
                "[a.body, b.body]"
            ),
        )
        .expect("les deux fixtures servies, forme courte et plurielle");
        let pair = result.cast::<rhai::Array>();
        assert_eq!(pair.len(), 2, "tableau de deux corps");
        assert_eq!(
            pair[0].clone().cast::<String>(),
            "du tenant",
            "fixture en forme courte servie à get_item(\"tenant\", …)"
        );
        assert_eq!(
            pair[1].clone().cast::<String>(),
            "du service",
            "fixture en forme plurielle servie à get_item(\"service\", …)"
        );
    }

    // ── Scenario « le mock refuse comme le réel » ──

    #[test]
    fn le_mock_refuse_comme_le_reel() {
        // Fixtures dont les champs RENDRAIENT le match positif si la validation locale
        // était sautée : kind inconnu et namespace invalide portés TELS QUELS par la
        // fixture. Un refus `DIAGC-001` prouve donc que les fixtures n'ont pas été
        // consultées.
        let fixtures = vec![
            fixture("pods", "ns1", "inst", "state", Ok(response(b"jamais servi"))),
            fixture("tenant", "Bad_NS", "inst", "state", Ok(response(b"jamais servi"))),
            fixture("tenant", "ns1", "inst", "secrets", Ok(response(b"jamais servi"))),
        ];
        for (kind, namespace, item) in [
            ("pods", "ns1", "state"),
            ("tenant", "Bad_NS", "state"),
            ("tenant", "ns1", "secrets"),
        ] {
            let source = format!("diag::get_item(\"{kind}\", \"{namespace}\", \"inst\", \"{item}\")");
            let err = eval(diag_mock_module(fixtures.clone()), &source)
                .expect_err("refus local AVANT toute consultation des fixtures");
            assert!(
                err.to_string().contains("DIAGC-001"),
                "DIAGC-001 attendu pour {source}, rendu : {err}"
            );
        }
        // Requête valide SANS fixture correspondante : DIAG-002, comme le serveur pour
        // une instance absente.
        let err = eval(
            diag_mock_module(fixtures),
            "diag::get_item(\"tenant\", \"ns1\", \"absente\", \"state\")",
        )
        .expect_err("instance sans fixture");
        assert!(
            err.to_string().contains("DIAG-002"),
            "DIAG-002 attendu, rendu : {err}"
        );
    }

    // ── Must « Servir le double » : l'outcome Err d'une fixture est rendu tel quel ──

    #[test]
    fn fixture_err_rendue_telle_quelle() {
        let outcome = Err(DiagError::Server {
            code: ServerCode::PackagesDisabled,
            status: 404,
            message: "paquets désactivés".to_string(),
        });
        let module = diag_mock_module(vec![fixture(
            "tenantinstances",
            "ns1",
            "inst",
            "packages",
            outcome,
        )]);
        let err = eval(
            module,
            "diag::get_item(\"tenant\", \"ns1\", \"inst\", \"packages\")",
        )
        .expect_err("l'erreur de la fixture est rendue");
        let shown = err.to_string();
        assert!(shown.contains("DIAG-007"), "le code serveur est porté : {shown}");
        assert!(
            shown.contains("paquets désactivés"),
            "le message du serveur est porté : {shown}"
        );
    }

    // ── Scenario « fonctions documentées sous metadata (diag) » : le double les porte
    //    à l'identique (même nom, mêmes commentaires, mêmes paramètres, même retour) ──

    #[cfg(feature = "metadata")]
    #[tokio::test(flavor = "multi_thread")]
    async fn metadata_du_mock_identiques_a_ceil_du_reel() {
        // La construction d'un `kube::Client` exige un runtime tokio (d'où le `#[tokio::test]`) ;
        // l'adresse morte n'est jamais touchée.
        install_provider_once();
        let config = kube::Config::new("http://127.0.0.1:1".parse().expect("uri du port mort"));
        let live = collect(diag_module(DiagClient::new(
            kube::Client::try_from(config).expect("client kube de test"),
            DiagConfig::default(),
        )));
        let mocked = collect(diag_mock_module(vec![]));
        assert_eq!(
            mocked, live,
            "même nom, mêmes commentaires ///, mêmes paramètres et même type de retour"
        );
        assert_eq!(live.len(), 1, "une seule fonction : get_item");
    }

    #[cfg(feature = "metadata")]
    fn collect(module: Module) -> Vec<(String, Vec<String>, Vec<String>, String)> {
        let mut engine = Engine::new();
        engine.register_static_module("diag", module.into());
        engine.collect_fn_metadata(
            None,
            |f| {
                Some((
                    f.metadata.name.to_string(),
                    f.metadata.params_info.iter().map(ToString::to_string).collect(),
                    f.metadata.comments.iter().map(ToString::to_string).collect(),
                    f.metadata.return_type.to_string(),
                ))
            },
            false,
        )
    }

    // `Scenario: sans la feature diag, rien n'existe` — verrouillé par le `cfg` des
    // déclarations de ./lib.rs et la compilation chaque-feature-isolée de la batterie
    // (`cargo hack check --each-feature`) : convention de la crate, pas de `trybuild` (lib.sdd).
}
