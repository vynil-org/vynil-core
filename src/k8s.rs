//! Kubernetes handlers.
//!
//! Feature `k8s` only (implies `rhai`). Provides `K8sGeneric` (CRUD via SSA + discovery cache),
//! `K8sObject` (per-object helpers), `K8sRaw` (raw API discovery) and typed workload helpers
//! (`K8sDeploy`, `K8sJob`, …). The API is Rhai-facing throughout (methods return [`crate::RhaiRes`]).
//!
//! The discovery cache is wired via `OnceLock` function pointers injected by the consumer (see
//! `context_is_wired` / `set_get_client` …) — the crate itself does not assume a kubeconfig.

use std::sync::{Arc, LazyLock, OnceLock};

use crate::{
    Error, Result, RhaiRes,
    engine::{Target, register_at, register_free_at, register_get_at, register_type_at},
    rhai_err, rhai_err_str,
};
use k8s_openapi::api::{
    apps::v1::{DaemonSet, Deployment, StatefulSet},
    batch::v1::Job,
};
use kube::{
    Client, Resource, ResourceExt,
    api::{
        Api, DeleteParams, DynamicObject, ListParams, ObjectList, PartialObjectMeta, Patch, PatchParams,
        PostParams,
    },
    discovery::{ApiCapabilities, ApiGroup, ApiResource, Discovery, Scope},
    runtime::wait::{Condition, await_condition, conditions},
};
use rhai::{Dynamic, Engine, Module, serde::to_dynamic};
use serde_json::json;
use tokio::sync::RwLock;

// ── Context function pointers (initialized by common at startup) ─────────────

/// Injected kube [`Client`] factory, set by the consumer via [`set_get_client`].
pub static GET_CLIENT: OnceLock<Box<dyn Fn() -> Client + Send + Sync>> = OnceLock::new();
/// Injected common-labels accessor, set by the consumer via [`set_get_labels`].
pub static GET_LABELS: OnceLock<Box<dyn Fn() -> Option<serde_json::Value> + Send + Sync>> = OnceLock::new();
/// Injected owner-reference accessor, set by the consumer via [`set_get_owner`].
pub static GET_OWNER: OnceLock<Box<dyn Fn() -> Option<serde_json::Value> + Send + Sync>> = OnceLock::new();
/// Injected owner-namespace accessor, set by the consumer via [`set_get_owner_ns`].
pub static GET_OWNER_NS: OnceLock<Box<dyn Fn() -> Option<String> + Send + Sync>> = OnceLock::new();

/// Injects the kube-client factory; first call wins, later calls are ignored.
pub fn set_get_client(f: Box<dyn Fn() -> Client + Send + Sync>) {
    GET_CLIENT.set(f).ok();
}
/// Injects the common-labels accessor; first call wins, later calls are ignored.
pub fn set_get_labels(f: Box<dyn Fn() -> Option<serde_json::Value> + Send + Sync>) {
    GET_LABELS.set(f).ok();
}
/// Injects the owner-reference accessor; first call wins, later calls are ignored.
pub fn set_get_owner(f: Box<dyn Fn() -> Option<serde_json::Value> + Send + Sync>) {
    GET_OWNER.set(f).ok();
}
/// Injects the owner-namespace accessor; first call wins, later calls are ignored.
pub fn set_get_owner_ns(f: Box<dyn Fn() -> Option<String> + Send + Sync>) {
    GET_OWNER_NS.set(f).ok();
}

/// True if the client name (`crate::set_client_name`) and the 4 context accessors have been
/// injected (see `common::context::wire_core_k8s`).
pub fn context_is_wired() -> bool {
    GET_CLIENT.get().is_some()
        && crate::client_name_is_set()
        && GET_LABELS.get().is_some()
        && GET_OWNER.get().is_some()
        && GET_OWNER_NS.get().is_some()
}

/// Builds the shared kube client from the injected [`GET_CLIENT`] factory.
///
/// # Panics
///
/// Panics if the k8s context was not wired (see [`context_is_wired`]).
#[allow(clippy::expect_used)] // panic by design: no error channel in the CLIENT/RAW_CLIENT static initializers (vyvil-core.sdd)
fn build_client() -> Client {
    let f = GET_CLIENT.get().expect("k8s context not initialized");
    crate::rt::block_on(async move { f() }).expect("k8s client factory requires a multi-thread tokio runtime")
}

// ── Contexte interne (k8s.sdd issue #79) ──────────────────────────────────────
//
// SEUL lecteur des statiques du module (`CLIENT`, `RAW_CLIENT`, `CACHE`) et des
// providers (`GET_LABELS`, `GET_OWNER`, `GET_OWNER_NS`) : tout le code du module
// passe par un contexte, plus aucun code de production ne lit lui-même ces
// statiques. Deux variantes : `Global` — les statiques et providers d'aujourd'hui,
// résolus aussi tardivement qu'aujourd'hui (mêmes paniques, mêmes instants :
// `CLIENT`/`RAW_CLIENT` par leur `LazyLock` respectif, `CACHE` au premier accès) —
// et `Instance` (issue #79) : le `kube::Client` fourni par l'hôte, son cache de
// discovery propre (peuplé au premier besoin, partagé par ses clones) et ses
// labels/owner — AUCUN repli sur les statiques ou providers globaux. `K8sGeneric`
// porte son contexte en champ privé ; les constructeurs de workloads et les
// résolveurs passent par des fonctions internes prenant `&Context`.

/// État interne du contexte d'instance (k8s.sdd issue #79) : le client fourni par
/// l'hôte, son cache de discovery propre (`None` tant que peuplé — un échec de
/// découverte n'y est JAMAIS mémorisé, l'appel suivant réessaie) et ses
/// labels/owner (AUCUN par défaut). Porté par `Arc` : les clones d'un même
/// contexte partagent le cache.
struct InstanceCtx {
    client: Client,
    cache: RwLock<Option<Discovery>>,
    labels: Option<serde_json::Value>,
    owner: Option<serde_json::Value>,
    owner_ns: Option<String>,
}

/// Le contexte d'exécution du module : seul lecteur de ses statiques et de ses
/// providers (k8s.sdd issue #79).
#[derive(Clone)]
enum Context {
    /// Le contexte global : les statiques et providers d'aujourd'hui.
    Global,
    /// Le contexte à instance : le client fourni par l'hôte, son cache propre et
    /// ses labels/owner (k8s.sdd issue #79) — partagé par ses clones.
    Instance(Arc<InstanceCtx>),
}

impl std::fmt::Debug for Context {
    /// Écrit à la main : rien du client (`kube::Client` et `Discovery` n'implémentent
    /// pas `Debug`, et le contrat k8s.sdd Exposes de [`K8sContext`] exige qu'aucun
    /// n'y figure).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Context::Global => f.write_str("Context::Global"),
            Context::Instance(_) => f.write_str("Context::Instance"),
        }
    }
}

/// Handle de lecture uniforme des deux formes de cache (issue #79) : le statique
/// global (typé `Discovery`, derrière son `LazyLock` — le premier accès panique
/// comme avant) ou le cache propre d'une instance (typé `Option<Discovery>`,
/// peuplé au premier besoin par [`Context::cache`]).
enum Cache<'a> {
    Global(&'a RwLock<Discovery>),
    Instance(&'a RwLock<Option<Discovery>>),
}

impl Context {
    /// Le client kube des opérations d'API (le statique [`CLIENT`] pour
    /// [`Context::Global`], le client fourni pour [`Context::Instance`]).
    fn client(&self) -> Client {
        match self {
            Context::Global => CLIENT.clone(),
            Context::Instance(inst) => inst.client.clone(),
        }
    }

    /// Le client kube dédié aux appels bruts (le statique [`RAW_CLIENT`] pour
    /// [`Context::Global`]) — un client DISTINCT de [`Self::client`] (k8s.sdd : deux
    /// clients possibles, jamais mutualisés). Le contexte d'instance n'a QU'UN client :
    /// [`Self::raw_client`] rend le client fourni (k8s.sdd `Must`, issue #79).
    fn raw_client(&self) -> Client {
        match self {
            Context::Global => RAW_CLIENT.clone(),
            Context::Instance(inst) => inst.client.clone(),
        }
    }

    /// Le cache de discovery, garanti peuplé pour la variante d'instance.
    ///
    /// `Global` : le statique [`CACHE`] — le premier accès panique comme avant
    /// (`LazyLock`, panic d'infrastructure contractée). `Instance` : peuplé au
    /// premier besoin (mêmes exclusions d'`APIServices` agrégés) ; un échec de
    /// découverte est rendu en ERREUR, jamais une panique, et RIEN n'est mémorisé :
    /// l'appel suivant réessaie (k8s.sdd `Must`, issue #79).
    async fn cache(&self) -> Result<Cache<'_>> {
        match self {
            Context::Global => Ok(Cache::Global(&CACHE)),
            Context::Instance(inst) => {
                if inst.cache.read().await.is_none() {
                    let mut guard = inst.cache.write().await;
                    if guard.is_none() {
                        *guard = Some(async_populate_cache(self).await?);
                    }
                }
                Ok(Cache::Instance(&inst.cache))
            }
        }
    }

    /// Les labels communs injectés à chaque écriture (provider `GET_LABELS` pour
    /// [`Context::Global`], ceux posés par `with_labels` pour [`Context::Instance`] —
    /// AUCUN par défaut, k8s.sdd issue #79).
    fn labels(&self) -> Option<serde_json::Value> {
        match self {
            Context::Global => GET_LABELS.get().and_then(|f| f()),
            Context::Instance(inst) => inst.labels.clone(),
        }
    }

    /// La owner-reference injectée à chaque écriture (provider `GET_OWNER` pour
    /// [`Context::Global`], celui posé par `with_owner` pour [`Context::Instance`] —
    /// un owner global n'est JAMAIS hérité, k8s.sdd issue #79).
    fn owner(&self) -> Option<serde_json::Value> {
        match self {
            Context::Global => GET_OWNER.get().and_then(|f| f()),
            Context::Instance(inst) => inst.owner.clone(),
        }
    }

    /// Le namespace du owner (provider `GET_OWNER_NS` pour [`Context::Global`], celui
    /// de `with_owner` pour [`Context::Instance`]).
    fn owner_ns(&self) -> Option<String> {
        match self {
            Context::Global => GET_OWNER_NS.get().and_then(|f| f()),
            Context::Instance(inst) => inst.owner_ns.clone(),
        }
    }

    /// Rafraîchit le cache de discovery depuis le cluster, gardant le précédent en cas
    /// de timeout ou d'échec (corps de [`update_cache`], routé par le contexte). Le
    /// contexte d'instance rafraîchit SON cache (k8s.sdd issue #79) ; une voie douce
    /// identique (warn, ancien gardé, RIEN mémorisé sur échec) : un refresh réussi
    /// REMPLIT le cache d'instance — même vide au premier passage, il devient `Some` — ;
    /// sur échec, rien n'est mémorisé et le prochain `resource` réessaie.
    fn refresh_cache(&self) {
        match self {
            Context::Global => {
                // La voie secours `rt::block_on` rend une erreur typée que `update_cache` n'a pas de
                // canal pour rendre (rend unité, k8s.sdd) : l'échec du pont est tracé par un warn de la
                // famille `E_DISCOVERY_WARN` nommant son exception, l'ancien cache est gardé (décision
                // du développeur principal 2026-10-10 — le silence du `.ok()` ne contractait rien).
                if let Err(e) = crate::rt::block_on(async move {
                    match tokio::time::timeout(std::time::Duration::from_mins(1), async_populate_cache(self))
                        .await
                    {
                        Ok(Ok(discovery)) => {
                            *CACHE.write().await = discovery;
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(
                                "E_DISCOVERY_WARN: update_k8s_crd_cache failed ({e}), keeping old cache"
                            );
                        }
                        Err(_) => {
                            tracing::warn!(
                                "E_DISCOVERY_TIMEOUT: update_k8s_crd_cache exceeded 60s, keeping old cache"
                            );
                        }
                    }
                }) {
                    tracing::warn!(
                        "E_DISCOVERY_WARN: update_k8s_crd_cache bridge failed ({e}), keeping old cache"
                    );
                }
            }
            Context::Instance(inst) => {
                // Même voie douce que [`Context::Global`] : timeout 60 s autour de la
                // nouvelle discovery, ancien gardé (RIEN mémorisé sur échec) et UN warn.
                let inst = Arc::clone(inst);
                if let Err(e) = crate::rt::block_on(async move {
                    let ctx = Context::Instance(Arc::clone(&inst));
                    match tokio::time::timeout(std::time::Duration::from_mins(1), async_populate_cache(&ctx))
                        .await
                    {
                        Ok(Ok(discovery)) => {
                            *inst.cache.write().await = Some(discovery);
                        }
                        Ok(Err(e)) => {
                            tracing::warn!(
                                "E_DISCOVERY_WARN: update_k8s_crd_cache failed ({e}), keeping old cache"
                            );
                        }
                        Err(_) => {
                            tracing::warn!(
                                "E_DISCOVERY_TIMEOUT: update_k8s_crd_cache exceeded 60s, keeping old cache"
                            );
                        }
                    }
                }) {
                    tracing::warn!(
                        "E_DISCOVERY_WARN: update_k8s_crd_cache bridge failed ({e}), keeping old cache"
                    );
                }
            }
        }
    }
}

/// Wait timeout as a [`std::time::Duration`]; a negative timeout clamps to zero (immediate timeout).
fn timeout_duration(timeout: i64) -> std::time::Duration {
    std::time::Duration::from_secs(u64::try_from(timeout).unwrap_or(0))
}

/// Normalizes a requested namespace: an empty string is treated as absent (k8s.sdd `Must`,
/// décision actée), so a handle falls back to all-namespaces instead of an invalid URL.
fn normalize_ns(ns: Option<String>) -> Option<String> {
    ns.filter(|s| !s.is_empty())
}

// ── Helper de wait unique (k8s.sdd `Must` l.183-199, décision actée) ─────────
//
// Les dix `await_condition` du module (six de `K8sObject`, quatre workloads) passent
// désormais par `wait_object` — seul appelant du module (le `Must not` « Réessayer une
// erreur hors des waits » interdit tout autre retry). Forme mesurée sur kube/kube-runtime
// 3.1.0 : la fonction libre `watcher::watch` n'existe plus et `watch_object` renvoie un
// `impl Stream` que le crate ne peut pas dérouler sans `futures` — sortie de la feature
// `k8s` (tâche Cargo close) et non ré-exportée par `kube`. `await_condition` 3.1 rend
// pourtant toute la matière du contrat : la PREMIÈRE erreur du watch sous
// `wait::Error::ProbeFailed(watcher::Error)`, et les événements « `Deleted` ou absence
// après l'avoir vu » par le `Ok(None)` de `watch_object` (mesuré : `Event::Delete(_)` et
// `InitDone if !obj_seen` → `None`) que la `Condition` reçoit comme `None`. Le retry est
// donc une boucle d'appels successifs à `await_condition`, avec le backoff posé par le
// helper — la lib documente d'ailleurs « You can apply your own backoff by not polling
// the stream ». Le `410 Gone` est traité en transitoire : mesuré, l'`ERROR` event 410
// resurface en `WatchError(Status)` ET remet la machine d'état à la re-LISTE (« HTTP
// GONE, means we have desynced and need to start over and re-list ») — le helper
// recommence donc sur une liste fraîche, resourceVersion renouvelée par la lib.

/// Backoff exponentiel entre deux tentatives de watch après erreur transitoire. Le
/// contrat impose la forme (« backoff exponentiel », tant que le timeout global n'est
/// pas écoulé), pas les constantes — valeurs mesurables par les tests (timeout de test
/// en secondes, granularité du contrat).
const WAIT_BACKOFF_INITIAL: std::time::Duration = std::time::Duration::from_millis(100);
const WAIT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(10);

/// Verdict du classement d'une erreur de watch (k8s.sdd `Must`) : réessai avec backoff
/// ou échec immédiat.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WatchFailure {
    Transient,
    Definitive,
}

/// Codes HTTP transitoires (k8s.sdd) : `429`, `5xx`, timeout de requête (`408`) et
/// `410 Gone` de `resourceVersion` périmée.
fn transient_wait_code(code: u16) -> bool {
    matches!(code, 408 | 410 | 429) || (500..=599).contains(&code)
}

/// Classe un `kube::Error` porté par une erreur de watch : statut HTTP par code ;
/// erreurs de transport (hyper, service tower, lecture du flux d'événements) = coupure
/// de connexion ou timeout → transitoire ; tout le reste (désérialisation, requête mal
/// formée…) = famille « requête invalide » → définitive.
fn transient_kube_wait_error(err: &kube::Error) -> WatchFailure {
    match err {
        kube::Error::Api(status) if transient_wait_code(status.code) => WatchFailure::Transient,
        kube::Error::HyperError(_) | kube::Error::Service(_) | kube::Error::ReadEvents(_) => {
            WatchFailure::Transient
        }
        _ => WatchFailure::Definitive,
    }
}

/// Classe l'erreur rendue par `await_condition` (k8s.sdd « classe les erreurs »).
fn classify_wait_error(err: &kube::runtime::wait::Error) -> WatchFailure {
    match err {
        kube::runtime::wait::Error::ProbeFailed(watcher_err) => match watcher_err {
            kube::runtime::watcher::Error::InitialListFailed(e)
            | kube::runtime::watcher::Error::WatchStartFailed(e)
            | kube::runtime::watcher::Error::WatchFailed(e) => transient_kube_wait_error(e),
            kube::runtime::watcher::Error::WatchError(status) => {
                if transient_wait_code(status.code) {
                    WatchFailure::Transient
                } else {
                    WatchFailure::Definitive
                }
            }
            // réponse sans resourceVersion : la resource ne supporte pas le watch,
            // réessayer ne peut rien changer — famille requête invalide.
            kube::runtime::watcher::Error::NoResourceVersion => WatchFailure::Definitive,
        },
    }
}

/// Attend que `cond` soit satisfaite sur l'objet `name`, timeout global en main propre
/// (toutes les waits du module quantifient via [`timeout_duration`]). Rend :
///
/// * `Ok(())` — condition satisfaite sur un objet du watch, ou (absence) acceptée par la
///   condition — c'est le succès de `wait_deleted` (`is_deleted` valide `None`) ;
/// * `Err(Error::Other)` chaîne exacte `object {name} was deleted while waiting` —
///   événement `Deleted` ou absence APRÈS l'avoir vu ; l'objet pas encore vu reste en
///   attente (comportement d'avant, hors du contrat de suppression) ;
/// * `Err(Error::KubeWaitError)` — erreur définitive du watch (401, 403, 404, requête
///   invalide), immédiate ;
/// * `Err(Error::Elapsed)` — timeout global écoulé (réessais à backoff exponentiel
///   autant que le temps reste : 429, 5xx, timeout, coupure, `410`).
async fn wait_object<T, C>(
    api: Api<T>,
    name: &str,
    timeout: std::time::Duration,
    cond: C,
) -> Result<(), Error>
where
    T: Clone + std::fmt::Debug + Send + serde::de::DeserializeOwned + Resource + 'static,
    C: Condition<T>,
{
    // L'objet a-t-il été vu au moins une fois : distingue « absence après l'avoir vu »
    // (suppression → échec) de « pas encore là » (on continue d'attendre).
    let seen = std::cell::Cell::new(false);
    // Budget temps restant tenu en Duration (jamais d'addition d'Instant : le
    // `arithmetic_side_effects` du harnais, et `timeout` peut être un nombre de secondes
    // énorme après clamp bas seulement — le budget ne déborde jamais, il se soldera en
    // Elapsed).
    let mut remaining = timeout;
    let mut backoff = WAIT_BACKOFF_INITIAL;
    loop {
        let attempt = tokio::time::Instant::now();
        let outcome = tokio::time::timeout(
            remaining,
            await_condition(api.clone(), name, |obj: Option<&T>| match obj {
                Some(_) => {
                    seen.set(true);
                    cond.matches_object(obj)
                }
                // L'absence satisfait les conditions qui l'acceptent (`wait_deleted`) ;
                // sinon elle ne clôt la wait comme suppression que si l'objet avait été
                // vu — sinon ce n'est pas une suppression subie, c'est l'objet attendu
                // qui n'est pas encore né.
                None => cond.matches_object(None) || seen.get(),
            }),
        )
        .await;
        match outcome {
            Err(elapsed) => return Err(Error::Elapsed(elapsed)),
            Ok(Ok(Some(_))) => return Ok(()),
            Ok(Ok(None)) => {
                if cond.matches_object(None) {
                    return Ok(());
                }
                return Err(Error::Other(format!("object {name} was deleted while waiting")));
            }
            Ok(Err(err)) => {
                if classify_wait_error(&err) == WatchFailure::Definitive {
                    return Err(Error::KubeWaitError(err));
                }
                // Transitoire : backoff borné par le temps restant ; si le délai
                // d'échéance coupe le sommeil, c'est le timeout global qui a gagné.
                remaining = remaining.saturating_sub(attempt.elapsed());
                let slept = tokio::time::Instant::now();
                if let Err(elapsed) = tokio::time::timeout(remaining, tokio::time::sleep(backoff)).await {
                    return Err(Error::Elapsed(elapsed));
                }
                remaining = remaining.saturating_sub(slept.elapsed());
                backoff = backoff.saturating_mul(2).min(WAIT_BACKOFF_MAX);
            }
        }
    }
}

// ── k8sgeneric ───────────────────────────────────────────────────────────────

/// Shared kube client, built from the injected factory on first access.
///
/// Panics on first access if the k8s context was not wired (see [`context_is_wired`]).
pub static CLIENT: LazyLock<Client> = LazyLock::new(build_client);

fn aggregated_apiservice_group(spec: &serde_json::Value) -> Option<String> {
    spec.get("service").filter(|s| !s.is_null())?;
    spec.get("group")
        .and_then(|g| g.as_str())
        .filter(|g| !g.is_empty())
        .map(std::string::ToString::to_string)
}

async fn excluded_apiservice_groups(ctx: &Context) -> Vec<String> {
    let ar = ApiResource {
        group: "apiregistration.k8s.io".to_string(),
        version: "v1".to_string(),
        api_version: "apiregistration.k8s.io/v1".to_string(),
        kind: "APIService".to_string(),
        plural: "apiservices".to_string(),
    };
    let api: Api<DynamicObject> = Api::all_with(ctx.client(), &ar);
    match api.list(&ListParams::default()).await {
        Ok(list) => list
            .items
            .iter()
            .filter_map(|obj| aggregated_apiservice_group(obj.data.get("spec")?))
            .collect(),
        Err(e) => {
            tracing::warn!("E_DISCOVERY_WARN: cannot list APIServices ({e}), proceeding without exclusions");
            vec![]
        }
    }
}

async fn async_populate_cache(ctx: &Context) -> Result<Discovery> {
    let excluded = excluded_apiservice_groups(ctx).await;
    let excluded_refs: Vec<&str> = excluded.iter().map(std::string::String::as_str).collect();
    Discovery::new(ctx.client())
        .exclude(&excluded_refs)
        .run()
        .await
        .map_err(Error::KubeError)
}

#[allow(clippy::expect_used)] // panic by design: no error channel in the CACHE static initializer (vyvil-core.sdd)
fn populate_cache(ctx: &Context) -> Discovery {
    crate::rt::block_on(async_populate_cache(ctx))
        .and_then(|r| r)
        .expect("create discovery (excluding api-services)")
}

/// Discovery cache, populated from the cluster on first access.
///
/// Panics on first access if discovery fails; use [`update_cache`] for a graceful refresh.
pub static CACHE: LazyLock<RwLock<Discovery>> =
    LazyLock::new(|| RwLock::new(populate_cache(&Context::Global)));

/// Refreshes the discovery cache from the cluster, keeping the previous one on timeout or failure.
///
/// Exposed to Rhai as `update_k8s_crd_cache`.
pub fn update_cache() {
    Context::Global.refresh_cache();
}

/// A single live Kubernetes object: its API handle plus the metadata fetched at creation.
#[derive(Clone, Debug)]
pub struct K8sObject {
    /// API handle used for every operation on this object.
    pub api: Api<DynamicObject>,
    /// Partial metadata fetched when the object was obtained (via `get_obj`).
    pub obj: PartialObjectMeta,
    /// Kind recorded on the [`K8sGeneric`] this object came from.
    pub kind: String,
}
impl K8sObject {
    /// Deletes the object with foreground propagation.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::KubeError`] if the API call fails.
    pub fn rhai_delete(&mut self) -> RhaiRes<()> {
        crate::rt::block_on(async move {
            self.api
                .delete(&self.obj.name_any(), &DeleteParams::foreground())
                .await
                .map_err(Error::KubeError)
                .map(|_| ())
        })
        .and_then(|r| r)
        .map_err(rhai_err)
    }

    /// Waits until this object's uid is observed as deleted, up to `timeout` seconds.
    ///
    /// A `Deleted` watch event (or the object's absence) is this wait's success, where it
    /// fails the other waits (see the shared `wait_object` helper, k8s.sdd `Must`).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if the object has no uid, if `timeout` elapses ([`Error::Elapsed`])
    /// or if the watch fails definitively ([`Error::KubeWaitError`]).
    pub fn rhai_wait_deleted(&mut self, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        let uid = self
            .obj
            .uid()
            .ok_or_else(|| rhai_err_str(format!("cannot wait for deletion of {name}: uid is missing")))?;
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            conditions::is_deleted(&uid),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }

    /// This object's metadata rendered as a Rhai value.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`] if the metadata cannot be
    /// converted to a Rhai value.
    pub fn get_metadata(&mut self) -> RhaiRes<Dynamic> {
        let v = serde_json::to_value(self.obj.metadata.clone())
            .map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Runtime kind read from the object's own type fields (empty when absent).
    pub fn get_kind(&mut self) -> String {
        if let Some(t) = self.obj.types.clone() {
            t.kind
        } else {
            String::new()
        }
    }

    /// Kind recorded on the [`K8sGeneric`] this object was fetched from.
    pub fn original_kind(&mut self) -> String {
        self.kind.clone()
    }

    /// Condition matching when `status.conditions` contains `cond` with `status: "True"`.
    #[must_use]
    pub fn is_condition(cond: String) -> impl Condition<DynamicObject> {
        move |obj: Option<&DynamicObject>| {
            let Some(conditions) = obj
                .and_then(|o| o.data.get("status"))
                .and_then(|s| s.get("conditions"))
                .and_then(|c| c.as_array())
            else {
                return false;
            };
            conditions.iter().any(|c| {
                c.get("type").and_then(|t| t.as_str()) == Some(cond.as_str())
                    && c.get("status").and_then(|s| s.as_str()) == Some("True")
            })
        }
    }

    /// Waits up to `timeout` seconds for `condition` to become `True` on this object.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// Transient watch errors (429, 5xx, timeouts, connection drops, `410 Gone`) are
    /// retried with exponential backoff until the global timeout (shared `wait_object`
    /// helper, k8s.sdd `Must`).
    pub fn wait_condition(&mut self, condition: String, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            Self::is_condition(condition),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }

    /// Condition matching when `status.<prop>` is the boolean `true`.
    #[must_use]
    pub fn is_status(prop: String) -> impl Condition<DynamicObject> {
        move |obj: Option<&DynamicObject>| {
            obj.and_then(|o| o.data.get("status"))
                .and_then(|s| s.get(prop.as_str()))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
        }
    }

    /// Condition matching when `status.<prop>` is present and not null.
    #[must_use]
    pub fn have_status(prop: String) -> impl Condition<DynamicObject> {
        move |obj: Option<&DynamicObject>| {
            obj.and_then(|o| o.data.get("status"))
                .and_then(|s| s.get(prop.as_str()))
                .is_some_and(|v| !v.is_null())
        }
    }

    /// Condition matching when `status.<prop>` equals the string `value`.
    #[must_use]
    pub fn have_status_value(prop: String, value: String) -> impl Condition<DynamicObject> {
        move |obj: Option<&DynamicObject>| {
            obj.and_then(|o| o.data.get("status"))
                .and_then(|s| s.get(prop.as_str()))
                .and_then(|v| v.as_str())
                .is_some_and(|v| v == value.as_str())
        }
    }

    /// Waits up to `timeout` seconds for `status.<prop>` to become the boolean `true`.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// See the shared `wait_object` helper (k8s.sdd `Must`) for the retry contract.
    pub fn wait_status(&mut self, prop: String, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        tracing::debug!("wait_status({}) for {} {}", &prop, self.kind, name);
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            Self::is_status(prop),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }

    /// Waits up to `timeout` seconds for `status.<prop>` to appear (non-null).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// See the shared `wait_object` helper (k8s.sdd `Must`) for the retry contract.
    pub fn wait_status_prop(&mut self, prop: String, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        tracing::debug!("wait_status({}) for {} {}", &prop, self.kind, name);
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            Self::have_status(prop),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }

    /// Waits up to `timeout` seconds for `status.<prop>` to equal the string `value`.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// See the shared `wait_object` helper (k8s.sdd `Must`) for the retry contract.
    pub fn wait_status_string(&mut self, prop: String, value: String, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        tracing::debug!("wait_status({}) for {} {}", &prop, self.kind, name);
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            Self::have_status_value(prop, value),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }

    /// Wait until a caller-supplied Rhai predicate returns `true` for this object.
    ///
    /// The predicate is called with the object rendered as a map (`metadata` / `spec` /
    /// `status` / …, exactly the shape `<K8sGeneric>.get(name)` returns) and must return a
    /// boolean. It is re-evaluated on every watch event until it returns `true` or `timeout`
    /// seconds elapse. Unlike `wait_status*`, the predicate can inspect arbitrarily nested
    /// fields (`obj.status.ceph.versions.overall.len() == 1`, …). A predicate that raises is
    /// NOT fatal (k8s.sdd `Must`, décision actée): the exception may be transient (a
    /// `status` not yet populated), so the wait continues; a later satisfying event succeeds
    /// and the exception is forgotten. Only when the timeout expires is the LAST predicate
    /// exception returned, in place of a misleading [`Error::Elapsed`].
    ///
    /// # Errors
    ///
    /// Returns the predicate's last Rhai error at timeout (if any raised), otherwise a Rhai
    /// error if `timeout` elapses ([`Error::Elapsed`]), the object is deleted mid-wait, or
    /// the watch fails definitively ([`Error::KubeWaitError`]).
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn wait_for(
        ctx: rhai::NativeCallContext,
        obj: &mut K8sObject,
        predicate: rhai::FnPtr,
        timeout: i64,
    ) -> RhaiRes<()> {
        let name = obj.obj.name_any();
        let api = obj.api.clone();
        tracing::debug!("wait_for({}) for {} {}", predicate.fn_name(), obj.kind, name);
        // `wait_object` only sees booleans; stash the LAST predicate exception here (an
        // earlier one is overwritten, a satisfying event makes it moot) so the timeout can
        // surface it instead of a misleading Elapsed (k8s.sdd `Must`, Handles l.411-413).
        let pred_err: std::cell::RefCell<Option<Box<rhai::EvalAltResult>>> = std::cell::RefCell::new(None);
        let cond = |o: Option<&DynamicObject>| -> bool {
            let Some(dynobj) = o else { return false };
            let value = match to_dynamic(dynobj) {
                Ok(v) => v,
                Err(e) => {
                    *pred_err.borrow_mut() = Some(e);
                    return false;
                }
            };
            match predicate.call_within_context::<Dynamic>(&ctx, (value,)) {
                Ok(r) => r.as_bool().unwrap_or(false),
                Err(e) => {
                    *pred_err.borrow_mut() = Some(e);
                    false
                }
            }
        };
        let outcome =
            crate::rt::block_on(wait_object(api, &name, timeout_duration(timeout), cond)).and_then(|r| r);
        if matches!(outcome, Err(Error::Elapsed(_)))
            && let Some(e) = pred_err.into_inner()
        {
            return Err(e);
        }
        outcome.map_err(rhai_err)
    }
}

/// Generic resource handle resolved from the discovery cache (`K8sGeneric` in Rhai).
#[derive(Clone, Debug)]
pub struct K8sGeneric {
    /// Resolved API handle, `None` when the kind/plural was not found in the discovery cache.
    pub api: Option<Api<DynamicObject>>,
    /// Namespace requested at construction, if any.
    pub ns: Option<String>,
    /// Discovery scope of the resolved resource.
    pub scope: Scope,
    /// Resolved kind (empty when unresolved).
    pub kind: String,
    /// Execution context (k8s.sdd issue #79): the cache and client this handle was
    /// resolved through, and the labels/owner providers its writes read. Private —
    /// the handle is built by [`K8sGeneric::new`] and friends, not by literal.
    ctx: Context,
}

/// Picks a resource from the discovery groups: the predicate decides the matches,
/// the multi-group ambiguity is decided by the lexicographically smallest group name
/// (`min_by_key` — the core group wins by construction, k8s.sdd `Must`). Shared by
/// [`resolve`] and [`resolve_api_version`].
fn pick_resource(
    disco: &Discovery,
    matches: impl Fn(&ApiGroup, &ApiResource) -> bool,
) -> Option<(ApiResource, ApiCapabilities)> {
    disco
        .groups()
        .flat_map(|group| {
            group
                .resources_by_stability()
                .into_iter()
                .map(move |res: (ApiResource, ApiCapabilities)| (group, res))
        })
        .filter(|(group, (res, _))| matches(group, res))
        .min_by_key(|(group, _res)| group.name())
        .map(|(_, res)| res)
}

/// Resolves a resource by kind or plural from the discovery cache — internal, takes the
/// context to read from (k8s.sdd issue #79). Body of [`K8sGeneric::new`].
fn resolve(ctx: &Context, name: &str, ns: Option<String>) -> Result<K8sGeneric> {
    // Un ns vide est traité comme absent (k8s.sdd `Must`, décision actée) : pas d'URL
    // invalide, repli all-namespaces ; le `ns` stocké sur le handle suit la même règle.
    let ns = normalize_ns(ns);
    crate::rt::block_on(async move {
        // Le cache d'instance se peuple au premier besoin ; un échec de découverte est
        // une erreur rendue, jamais une panique (k8s.sdd issue #79).
        let cache = ctx.cache().await?;
        let picked = match &cache {
            Cache::Global(lock) => {
                let guard = lock.read().await;
                pick_resource(&guard, |_group, res| {
                    name.eq_ignore_ascii_case(&res.kind) || name.eq_ignore_ascii_case(&res.plural)
                })
            }
            Cache::Instance(lock) => {
                let guard = lock.read().await;
                // `cache()` garantit le peuplement sur sa voie Ok.
                guard.as_ref().and_then(|disco| {
                    pick_resource(disco, |_group, res| {
                        name.eq_ignore_ascii_case(&res.kind) || name.eq_ignore_ascii_case(&res.plural)
                    })
                })
            }
        };
        if let Some((res, cap)) = picked {
            tracing::debug!("K8sGeneric::new Using {}/{}/{}", res.group, res.version, res.kind);
            // Scope retenu (k8s.sdd `Must`) : Cluster OU ns absent OU ns vide →
            // all_with ; sinon namespaced_with. `default_namespaced_with` était
            // inatteignable (exigeait ns.is_none() faux et ns == None) — supprimé.
            let api = match ns.as_ref().filter(|_| cap.scope != Scope::Cluster) {
                Some(namespace) => Api::namespaced_with(ctx.client(), namespace, &res),
                None => Api::all_with(ctx.client(), &res),
            };
            Ok(K8sGeneric {
                api: Some(api),
                ns,
                scope: cap.scope,
                kind: res.kind,
                ctx: ctx.clone(),
            })
        } else {
            Ok(K8sGeneric {
                api: None,
                ns: None,
                scope: Scope::Cluster,
                kind: String::new(),
                ctx: ctx.clone(),
            })
        }
    })
    .and_then(|r| r)
}

/// Resolves a resource by api group, version and kind/plural from the discovery cache —
/// internal, takes the context to read from (k8s.sdd issue #79). Body of
/// [`K8sGeneric::new_api_version`].
fn resolve_api_version(
    ctx: &Context,
    api_group: &str,
    version: &str,
    name: &str,
    ns: Option<String>,
) -> Result<K8sGeneric> {
    // Un ns vide est traité comme absent (k8s.sdd `Must`, décision actée), même règle que
    // dans `resolve`.
    let ns = normalize_ns(ns);
    crate::rt::block_on(async move {
        // Même peuplement paresseux du cache d'instance que dans `resolve`.
        let cache = ctx.cache().await?;
        let picked = match &cache {
            Cache::Global(lock) => {
                let guard = lock.read().await;
                pick_resource(&guard, |group, res| {
                    group.name() == api_group
                        && res.version == version
                        && (name.eq_ignore_ascii_case(&res.kind) || name.eq_ignore_ascii_case(&res.plural))
                })
            }
            Cache::Instance(lock) => {
                let guard = lock.read().await;
                guard.as_ref().and_then(|disco| {
                    pick_resource(disco, |group, res| {
                        group.name() == api_group
                            && res.version == version
                            && (name.eq_ignore_ascii_case(&res.kind)
                                || name.eq_ignore_ascii_case(&res.plural))
                    })
                })
            }
        };
        if let Some((res, cap)) = picked {
            tracing::debug!(
                "K8sGeneric::new_api_version Using {}/{}/{}",
                res.group,
                res.version,
                res.kind
            );
            // Même scope retenu que `resolve` (k8s.sdd `Must`) ; branche
            // `default_namespaced_with` inatteignable supprimée.
            let api = match ns.as_ref().filter(|_| cap.scope != Scope::Cluster) {
                Some(namespace) => Api::namespaced_with(ctx.client(), namespace, &res),
                None => Api::all_with(ctx.client(), &res),
            };
            Ok(K8sGeneric {
                api: Some(api),
                ns,
                scope: cap.scope,
                kind: res.kind,
                ctx: ctx.clone(),
            })
        } else {
            Ok(K8sGeneric {
                api: None,
                ns: None,
                scope: Scope::Cluster,
                kind: String::new(),
                ctx: ctx.clone(),
            })
        }
    })
    .and_then(|r| r)
}

/// Splits `api_version` on `/` and delegates to [`resolve_api_version`] (with group) or
/// [`resolve`] (without: the provided version is ignored — documented behavior, k8s.sdd
/// `Must`). Body of [`K8sGeneric::new_group_ns`], shared with the instance module's
/// `resource` closure (k8s.sdd issue #79).
fn resolve_group_ns(ctx: &Context, api_version: &str, name: &str, ns: &str) -> Result<K8sGeneric> {
    let arr = api_version.split('/').collect::<Vec<&str>>();
    if arr.len() > 1 {
        resolve_api_version(ctx, arr[0], arr[1], name, Some(ns.to_string()))
    } else {
        resolve(ctx, name, Some(ns.to_string()))
    }
}

impl K8sGeneric {
    /// Resolves a resource by kind or plural (case-insensitive) from the discovery cache.
    ///
    /// On ambiguity the lexicographically smallest group wins (the core group in practice).
    /// Returns a handle with `api: None` when nothing matches.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Other`] (“requires a multi-thread tokio runtime”) when called from a
    /// `current_thread` tokio runtime: the cache read rides `crate::rt::block_on` (rt.sdd),
    /// which refuses without polling the future (k8s.sdd `Raises`, décision du développeur
    /// principal 2026-10-10). Returns [`Error::Stdio`] if the no-runtime fallback cannot
    /// build its temporary runtime.
    pub fn new(name: &str, ns: Option<String>) -> Result<Self> {
        resolve(&Context::Global, name, ns)
    }

    /// Resolves a resource by api group, version and kind/plural from the discovery cache.
    ///
    /// Returns a handle with `api: None` when nothing matches.
    ///
    /// # Errors
    ///
    /// Same bridge errors as [`Self::new`]: [`Error::Other`] when called from a
    /// `current_thread` tokio runtime, [`Error::Stdio`] if the no-runtime fallback cannot
    /// build its temporary runtime (k8s.sdd `Raises`).
    pub fn new_api_version(api_group: &str, version: &str, name: &str, ns: Option<String>) -> Result<Self> {
        resolve_api_version(&Context::Global, api_group, version, name, ns)
    }

    /// Rhai constructor `k8s_resource(name, ns)`: namespaced [`Self::new`].
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the bridge error of [`Self::new`] (converted by
    /// [`crate::rhai_err`], k8s.sdd `Raises`).
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn new_ns(name: String, ns: String) -> RhaiRes<K8sGeneric> {
        K8sGeneric::new(name.as_str(), Some(ns)).map_err(rhai_err)
    }

    /// Rhai constructor `k8s_resource(name)`: cluster-wide [`Self::new`] lookup.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the bridge error of [`Self::new`] (converted by
    /// [`crate::rhai_err`], k8s.sdd `Raises`).
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn new_global(name: String) -> RhaiRes<K8sGeneric> {
        K8sGeneric::new(name.as_str(), None).map_err(rhai_err)
    }

    /// Rhai constructor `k8s_resource(api_version, name, ns)`: splits `api_version` on `/`
    /// and delegates to [`Self::new_api_version`] (or [`Self::new`] when no group is present).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the bridge error of the delegated constructor
    /// (converted by [`crate::rhai_err`], k8s.sdd `Raises`).
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn new_group_ns(api_version: String, name: String, ns: String) -> RhaiRes<K8sGeneric> {
        resolve_group_ns(&Context::Global, &api_version, name.as_str(), ns.as_str()).map_err(rhai_err)
    }

    /// Discovery scope as `"cluster"` or `"namespace"` for Rhai.
    pub fn rhai_get_scope(&mut self) -> String {
        if self.scope == Scope::Cluster {
            "cluster".to_string()
        } else {
            "namespace".to_string()
        }
    }

    /// True when the resource was resolved at construction ([`Self::api`] is set).
    #[must_use]
    pub fn exist(&self) -> bool {
        self.api.is_some()
    }

    /// [`Self::exist`] as a Rhai value.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if the boolean cannot be converted to a Rhai value (never in
    /// practice, kept for the `RhaiRes` shape).
    pub fn rhai_exist(&mut self) -> RhaiRes<Dynamic> {
        to_dynamic(self.api.is_some())
    }

    /// Lists all objects of this resource.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn list(&self) -> Result<ObjectList<DynamicObject>> {
        if let Some(api) = self.api.clone() {
            crate::rt::block_on(
                async move { api.list(&ListParams::default()).await.map_err(Error::KubeError) },
            )
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::list`] as a Rhai value.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::list`] errors or
    /// [`Error::SerializationError`].
    pub fn rhai_list(&mut self) -> RhaiRes<Dynamic> {
        let res = self.list().map_err(rhai_err)?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Lists objects of this resource matching a label selector (invalid selectors fail at
    /// request time).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn list_labels(&self, labels: String) -> Result<ObjectList<DynamicObject>> {
        if let Some(api) = self.api.clone() {
            crate::rt::block_on(async move {
                let mut lp = ListParams::default();
                lp = lp.labels(&labels);
                api.list(&lp).await.map_err(Error::KubeError)
            })
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::list_labels`] as a Rhai value.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::list_labels`] errors or
    /// [`Error::SerializationError`].
    pub fn rhai_list_labels(&mut self, labels: String) -> RhaiRes<Dynamic> {
        let res = self.list_labels(labels).map_err(rhai_err)?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Lists only the object metadata of this resource (cheaper full listing).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn list_meta(&self) -> Result<ObjectList<PartialObjectMeta>> {
        if let Some(api) = self.api.clone() {
            crate::rt::block_on(async move {
                api.list_metadata(&ListParams::default())
                    .await
                    .map_err(Error::KubeError)
            })
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::list_meta`] as a Rhai value.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::list_meta`] errors or
    /// [`Error::SerializationError`].
    pub fn rhai_list_meta(&mut self) -> RhaiRes<Dynamic> {
        let res = self.list_meta().map_err(rhai_err)?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Gets a single object by name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn get(&self, name: &str) -> Result<DynamicObject> {
        if let Some(api) = self.api.clone() {
            crate::rt::block_on(async move { api.get(name).await.map_err(Error::KubeError) }).and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::get`] as a Rhai value.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::get`] errors or [`Error::SerializationError`].
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_get(&mut self, name: String) -> RhaiRes<Dynamic> {
        let res = self.get(&name).map_err(rhai_err)?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Gets a single object's metadata by name.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn get_meta(&self, name: &str) -> Result<PartialObjectMeta> {
        if let Some(api) = self.api.clone() {
            crate::rt::block_on(async move { api.get_metadata(name).await.map_err(Error::KubeError) })
                .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::get_meta`] as a Rhai value.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::get_meta`] errors or
    /// [`Error::SerializationError`].
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_get_meta(&mut self, name: String) -> RhaiRes<Dynamic> {
        let res = self.get_meta(&name).map_err(rhai_err)?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Fetches the object's metadata and wraps it in a [`K8sObject`] bound to this resource.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::UnsupportedMethod`] (resource unresolved) or the
    /// [`Self::get_meta`] errors.
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_get_obj(&mut self, name: String) -> RhaiRes<K8sObject> {
        let Some(api) = self.api.clone() else {
            return Err(rhai_err(Error::UnsupportedMethod));
        };
        let res = self.get_meta(&name).map_err(rhai_err)?;
        Ok(K8sObject {
            api,
            obj: res,
            kind: self.kind.clone(),
        })
    }

    /// Deletes an object by name with foreground propagation.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn delete(&self, name: &str) -> Result<()> {
        if let Some(api) = self.api.clone() {
            crate::rt::block_on(async move {
                api.delete(name, &DeleteParams::foreground())
                    .await
                    .map_err(Error::KubeError)
                    .map(|_| ())
            })
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::delete`] variant for Rhai.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::delete`] errors.
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_delete(&mut self, name: String) -> RhaiRes<()> {
        self.delete(&name).map_err(rhai_err)
    }

    fn inject_labels_and_owner(
        &self,
        handle: serde_json::Map<String, serde_json::Value>,
    ) -> serde_json::Map<String, serde_json::Value> {
        prepare_handle(
            handle,
            self.ctx.labels(),
            self.ctx.owner(),
            self.ctx.owner_ns(),
            self.ns.clone(),
            self.scope == Scope::Namespaced,
        )
    }
}

// ── Pure helper — testable without a live K8s client ─────────────────────────

/// Normalizes a handle before create/replace/patch/apply: guarantees an object `metadata`,
/// injects missing common labels (never overriding existing ones) and, for a namespaced
/// resource in the owner's namespace, appends the owner reference — unless an entry with the
/// same `uid` is already present (dedup, k8s.sdd `Must`).
fn prepare_handle(
    mut handle: serde_json::Map<String, serde_json::Value>,
    labels: Option<serde_json::Value>,
    owner: Option<serde_json::Value>,
    owner_ns: Option<String>,
    my_ns: Option<String>,
    is_namespaced: bool,
) -> serde_json::Map<String, serde_json::Value> {
    if !handle.get("metadata").is_some_and(serde_json::Value::is_object) {
        handle.insert("metadata".to_string(), json!({}));
    }
    let Some(metadata) = handle
        .get_mut("metadata")
        .and_then(serde_json::Value::as_object_mut)
    else {
        // unreachable: the branch above just forced metadata to be an object
        return handle;
    };
    if let Some(labels) = labels {
        if !metadata.get("labels").is_some_and(serde_json::Value::is_object) {
            metadata.insert("labels".to_string(), json!({}));
        }
        if let Some(label_map) = labels.as_object()
            && let Some(existing) = metadata
                .get_mut("labels")
                .and_then(serde_json::Value::as_object_mut)
        {
            for (k, v) in label_map {
                if !existing.contains_key(k.as_str()) {
                    existing.insert(k.clone(), v.clone());
                }
            }
        }
    }
    if is_namespaced
        && let Some(owner) = owner
        && let Some(ns) = owner_ns
        && let Some(mine) = my_ns
        && ns == mine
    {
        let references = metadata
            .entry("ownerReferences".to_string())
            .or_insert_with(|| json!([]));
        match references {
            serde_json::Value::Array(items) => {
                // Dédoublonnage par `uid` (k8s.sdd `Must`, décision actée) : APPENDU par
                // défaut, SAUF si une entrée de même uid figure déjà. Un owner sans `uid`
                // n'a rien à faire correspondre : appendu telle quelle (jamais jeté).
                let uid = owner.get("uid");
                if uid.is_none() || !items.iter().any(|existing| existing.get("uid") == uid) {
                    items.push(owner);
                }
            }
            // malformed (non-array) references are replaced rather than panicking
            other => *other = vec![owner].into(),
        }
    }
    handle
}

impl K8sGeneric {
    /// Creates a resource from a handle map (labels/owner refs injected first).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved,
    /// [`Error::SerializationError`] if the handle is not a valid object, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn create(&self, data: serde_json::Map<String, serde_json::Value>) -> Result<DynamicObject> {
        if let Some(api) = self.api.clone() {
            let handle = self.inject_labels_and_owner(data);
            crate::rt::block_on(async move {
                match serde_json::from_value(handle.into()) {
                    Ok(obj) => api
                        .create(&PostParams::default(), &obj)
                        .await
                        .map_err(Error::KubeError),
                    Err(e) => Err(Error::SerializationError(e)),
                }
            })
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::create`] variant for Rhai, taking the handle as a Rhai map.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if the map cannot be deserialized, or wrapping the
    /// [`Self::create`] errors and [`Error::SerializationError`].
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_create(&mut self, data: rhai::Dynamic) -> RhaiRes<Dynamic> {
        let data = rhai::serde::from_dynamic(&data)?;
        let res = self.create(data).map_err(|e: Error| rhai_err(e))?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Replaces (full update) a named resource from a handle map.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved,
    /// [`Error::SerializationError`] if the handle is not a valid object, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn replace(
        &self,
        name: &str,
        data: serde_json::Map<String, serde_json::Value>,
    ) -> Result<DynamicObject> {
        if let Some(api) = self.api.clone() {
            let handle = self.inject_labels_and_owner(data);
            crate::rt::block_on(async move {
                match serde_json::from_value(handle.into()) {
                    Ok(obj) => api
                        .replace(name, &PostParams::default(), &obj)
                        .await
                        .map_err(Error::KubeError),
                    Err(e) => Err(Error::SerializationError(e)),
                }
            })
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::replace`] variant for Rhai.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if the map cannot be deserialized, or wrapping the
    /// [`Self::replace`] errors and [`Error::SerializationError`].
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_replace(&mut self, name: String, data: rhai::Dynamic) -> RhaiRes<Dynamic> {
        let data = rhai::serde::from_dynamic(&data)?;
        let res = self.replace(&name, data).map_err(|e: Error| rhai_err(e))?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Server-side applies a patch as the configured field manager (forced).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails.
    pub fn patch(
        &self,
        name: &str,
        patch_data: serde_json::Map<String, serde_json::Value>,
    ) -> Result<DynamicObject> {
        if let Some(api) = self.api.clone() {
            let handle = self.inject_labels_and_owner(patch_data);
            crate::rt::block_on(async move {
                api.patch(
                    name,
                    &PatchParams::apply(&crate::get_client_name()).force(),
                    &Patch::Apply(handle),
                )
                .await
                .map_err(Error::KubeError)
            })
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::patch`] variant for Rhai.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if the map cannot be deserialized, or wrapping the
    /// [`Self::patch`] errors and [`Error::SerializationError`].
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_patch(&mut self, name: String, data: rhai::Dynamic) -> RhaiRes<Dynamic> {
        let data = rhai::serde::from_dynamic(&data)?;
        let res = self.patch(&name, data).map_err(|e: Error| rhai_err(e))?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }

    /// Server-side applies a patch (as [`Self::patch`]), tolerating the immutable-spec error of
    /// an already-completed `Job` by returning the current object instead of failing.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedMethod`] if the resource was not resolved, or
    /// [`Error::KubeError`] if the API call fails and the completed-Job fallback does not apply.
    pub fn apply(
        &self,
        name: &str,
        patch_data: serde_json::Map<String, serde_json::Value>,
    ) -> Result<DynamicObject> {
        if let Some(api) = self.api.clone() {
            let kind = patch_data
                .get("kind")
                .and_then(|k| k.as_str())
                .unwrap_or("")
                .to_string();
            let handle = self.inject_labels_and_owner(patch_data);
            let api_for_get = api.clone();
            crate::rt::block_on(async move {
                match api
                    .patch(
                        name,
                        &PatchParams::apply(&crate::get_client_name()).force(),
                        &Patch::Apply(handle),
                    )
                    .await
                {
                    Ok(obj) => Ok(obj),
                    Err(e) => {
                        if kind == "Job"
                            && e.to_string().contains("immutable")
                            && let Ok(current) = api_for_get.get(name).await
                            && job_is_completed(&current.data)
                        {
                            tracing::debug!(
                                "Job {name} spec.template immutable but already completed — skipping"
                            );
                            return Ok(current);
                        }
                        Err(Error::KubeError(e))
                    }
                }
            })
            .and_then(|r| r)
        } else {
            Err(Error::UnsupportedMethod)
        }
    }

    /// [`Self::apply`] variant for Rhai.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if the map cannot be deserialized, or wrapping the [`Self::apply`]
    /// errors and [`Error::SerializationError`].
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn rhai_apply(&mut self, name: String, data: rhai::Dynamic) -> RhaiRes<Dynamic> {
        let data = rhai::serde::from_dynamic(&data)?;
        let res = self.apply(&name, data).map_err(|e: Error| rhai_err(e))?;
        let v = serde_json::to_value(res).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        to_dynamic(v)
    }
}

/// Vrai si le Job est terminé : condition `Complete` à `"True"` OU `status.completionTime`
/// présent (k8s.sdd `Must`, décision actée). `status.succeeded > 0` seul ne compte plus —
/// un Job à `completions` multiples encore actif ne doit pas voir son erreur d'apply masquée.
/// Le `wait_done` du workload `Job` (kube `is_job_completed`, condition `Complete`) concorde.
fn job_is_completed(data: &serde_json::Value) -> bool {
    let Some(status) = data.get("status") else {
        return false;
    };
    if status
        .get("conditions")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|conditions| {
            conditions.iter().any(|c| {
                c.get("type").and_then(serde_json::Value::as_str) == Some("Complete")
                    && c.get("status").and_then(serde_json::Value::as_str) == Some("True")
            })
        })
    {
        return true;
    }
    status.get("completionTime").is_some()
}

// ── k8sraw ───────────────────────────────────────────────────────────────────

/// Shared kube client dedicated to raw API calls, built like [`CLIENT`].
///
/// Panics on first access if the k8s context was not wired (see [`context_is_wired`]).
pub static RAW_CLIENT: LazyLock<Client> = LazyLock::new(build_client);

/// Raw HTTP access to the Kubernetes API server through the kube client (`K8sRaw` in Rhai).
#[derive(Clone)]
pub struct K8sRaw {
    /// Underlying kube client (the shared [`RAW_CLIENT`] by default).
    pub client: Client,
}

impl Default for K8sRaw {
    fn default() -> Self {
        Self::new()
    }
}

impl K8sRaw {
    /// Builds a [`K8sRaw`] bound to the shared [`RAW_CLIENT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            client: Context::Global.raw_client(),
        }
    }

    /// GETs a path on the API server and returns the JSON body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::RawHTTP`] if the request cannot be built, or [`Error::KubeError`] if the
    /// call fails or the body is not valid JSON.
    pub async fn get_url(&self, url: String) -> Result<serde_json::Value> {
        let req = http::Request::get(url)
            .body(Vec::default())
            .map_err(Error::RawHTTP)?;
        let resp = self
            .client
            .request::<serde_json::Value>(req)
            .await
            .map_err(Error::KubeError)?;
        Ok(resp)
    }

    /// GETs a path with the aggregated-discovery `Accept` header (v2/v2beta1 JSON).
    ///
    /// # Errors
    ///
    /// Returns [`Error::RawHTTP`] if the request cannot be built, or [`Error::KubeError`] if the
    /// call fails or the body is not valid JSON.
    pub async fn get_url_as_disco(&self, url: String) -> Result<serde_json::Value> {
        let req = http::Request::get(url)
            .header("Accept", "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList,application/json;g=apidiscovery.k8s.io;v=v2beta1;as=APIGroupDiscoveryList,application/json")
            .body(Vec::default()).map_err(Error::RawHTTP)?;
        let resp = self
            .client
            .request::<serde_json::Value>(req)
            .await
            .map_err(Error::KubeError)?;
        Ok(resp)
    }

    /// Cluster version information (server `/version` endpoint).
    ///
    /// # Errors
    ///
    /// Forwards the [`Self::get_url`] errors.
    pub async fn get_api_version(&self) -> Result<serde_json::Value> {
        self.get_url("/version".to_string()).await
    }

    /// Full API group discovery list (server `/apis` endpoint).
    ///
    /// # Errors
    ///
    /// Forwards the [`Self::get_url_as_disco`] errors.
    pub async fn get_api_resources(&self) -> Result<serde_json::Value> {
        self.get_url_as_disco("/apis".to_string()).await
    }

    /// [`Self::get_url`] rendered as a Rhai value (direct conversion, no JSON string
    /// round-trip — k8s.sdd `Must`, décision actée).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::get_url`] errors or a conversion failure.
    pub fn rhai_get_url(&mut self, url: String) -> RhaiRes<Dynamic> {
        crate::rt::block_on(async move {
            let res = self.get_url(url).await.map_err(rhai_err)?;
            to_dynamic(res)
        })
        .map_err(rhai_err)?
    }

    /// [`Self::get_api_version`] rendered as a Rhai value (direct conversion, no JSON string
    /// round-trip — k8s.sdd `Must`, décision actée).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::get_api_version`] errors or a conversion
    /// failure.
    pub fn rhai_get_api_version(&mut self) -> RhaiRes<Dynamic> {
        crate::rt::block_on(async move {
            let ver = self.get_api_version().await.map_err(rhai_err)?;
            to_dynamic(ver)
        })
        .map_err(rhai_err)?
    }

    /// [`Self::get_api_resources`] rendered as a Rhai value (direct conversion, no JSON
    /// string round-trip — k8s.sdd `Must`, décision actée).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping the [`Self::get_api_resources`] errors or a conversion
    /// failure.
    pub fn rhai_get_api_resources(&mut self) -> RhaiRes<Dynamic> {
        crate::rt::block_on(async move {
            let ver = self.get_api_resources().await.map_err(rhai_err)?;
            to_dynamic(ver)
        })
        .map_err(rhai_err)?
    }
}

// ── K8sContext (k8s.sdd issue #79) ────────────────────────────────────────────

/// Contexte d'exécution d'une instance : le `kube::Client` fourni par l'hôte, son
/// cache de discovery propre (peuplé au premier besoin, partagé par ses clones) et
/// ses labels/owner — il ne lit JAMAIS les statiques ni les providers globaux du
/// module. Deux contextes d'un même processus sont indépendants ; les objets rendus
/// par un contexte (handles, objets, workloads, raw) restent liés à lui.
#[derive(Clone)]
pub struct K8sContext {
    inst: Arc<InstanceCtx>,
}

impl K8sContext {
    /// Bâtit un contexte sur le `client` fourni par l'hôte : toutes les requêtes
    /// (discovery comprise) et le [`K8sRaw`] de cette instance passent par lui, SANS
    /// repli sur les statiques ou providers globaux. Ni labels, ni owner par défaut.
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self {
            inst: Arc::new(InstanceCtx {
                client,
                cache: RwLock::new(None),
                labels: None,
                owner: None,
                owner_ns: None,
            }),
        }
    }

    /// Pose les labels communs injectés à chaque écriture (mêmes règles que le
    /// provider global `GET_LABELS` : une map non-object est ignorée en silence).
    /// AUCUN par défaut ; un owner global n'est jamais hérité (k8s.sdd issue #79).
    #[must_use]
    pub fn with_labels(self, labels: serde_json::Value) -> Self {
        let inst = &self.inst;
        Self {
            inst: Arc::new(InstanceCtx {
                client: inst.client.clone(),
                cache: RwLock::new(None),
                labels: Some(labels),
                owner: inst.owner.clone(),
                owner_ns: inst.owner_ns.clone(),
            }),
        }
    }

    /// Pose la owner-reference injectée à chaque écriture dans SON namespace (mêmes
    /// règles que les providers globaux : injectée uniquement si le ns du handle
    /// égale celui-ci, sinon AUCUNE, en silence).
    #[must_use]
    pub fn with_owner(self, owner: serde_json::Value, namespace: impl Into<String>) -> Self {
        let inst = &self.inst;
        Self {
            inst: Arc::new(InstanceCtx {
                client: inst.client.clone(),
                cache: RwLock::new(None),
                labels: inst.labels.clone(),
                owner: Some(owner),
                owner_ns: Some(namespace.into()),
            }),
        }
    }

    /// Résout `name` (kind ou pluriel, casse indifférente) par le cache de discovery
    /// PROPRE à ce contexte, peuplé au premier besoin.
    ///
    /// # Errors
    ///
    /// [`Error::Other`] (« requires a multi-thread tokio runtime ») depuis un runtime
    /// `current_thread` (pont, ./rt.sdd) ; un échec de découverte est rendu ici en
    /// [`Error::KubeError`] — jamais une panique, RIEN n'est mémorisé : l'appel
    /// suivant réessaie (k8s.sdd `Must`, issue #79).
    pub fn resource(&self, name: &str, ns: Option<String>) -> Result<K8sGeneric> {
        resolve(&self.context(), name, ns)
    }

    /// Bâtit un [`K8sRaw`] lié au client de ce contexte : les appels bruts de cette
    /// instance ne touchent JAMAIS [`RAW_CLIENT`]. Le champ public `client` de
    /// [`K8sRaw`] suffit à le lier à son contexte (k8s.sdd Exposes, issue #79).
    #[must_use]
    pub fn raw(&self) -> K8sRaw {
        K8sRaw {
            client: self.inst.client.clone(),
        }
    }

    /// Le contexte interne (clone de l'`Arc` partagé).
    fn context(&self) -> Context {
        Context::Instance(Arc::clone(&self.inst))
    }

    /// Le contexte interne, `Arc` déplacé (le [`K8sContext`] est consommé).
    fn into_context(self) -> Context {
        Context::Instance(self.inst)
    }
}

impl std::fmt::Debug for K8sContext {
    /// Écrit à la main : RIEN du client (k8s.sdd Exposes, issue #79).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("K8sContext")
            .field("labels", &self.inst.labels)
            .field("owner", &self.inst.owner)
            .field("owner_ns", &self.inst.owner_ns)
            .finish()
    }
}

// ── k8sworkload ──────────────────────────────────────────────────────────────

/// Typed `DaemonSet` handle fetched from a namespace (`K8sDaemonSet` in Rhai).
#[derive(Clone, Debug)]
pub struct K8sDaemonSet {
    /// Namespace-scoped API handle for this `DaemonSet`.
    pub api: Api<DaemonSet>,
    /// The `DaemonSet` as fetched.
    pub obj: DaemonSet,
}

/// Fetches a `DaemonSet` by namespace and name — internal, takes the context to read
/// from (k8s.sdd issue #79). Body of [`K8sDaemonSet::get_deamonset`].
fn fetch_daemonset(ctx: &Context, namespace: &str, name: &str) -> RhaiRes<K8sDaemonSet> {
    // Un seul `Api` construit (k8s.sdd `Must`, nettoyage) : le handle porté réutilise
    // l'`Api` de la lecture. Le `ns` vide est TRAITÉ COMME ABSENT (k8s.sdd Scenario
    // « workloads — ns/name obligatoires », l. 674-677, rendu à la tâche de conversion
    // où verrou @tower-test et implémentation voyagent ensemble, Tasks l. 446-451) :
    // aucune URL `/namespaces//…`, repli toutes namespaces comme chez le resolveur.
    let api: Api<DaemonSet> = match normalize_ns(Some(namespace.to_string())) {
        Some(ns) => Api::namespaced(ctx.client(), &ns),
        None => Api::all(ctx.client()),
    };
    let d = crate::rt::block_on(async { api.get(name).await.map_err(Error::KubeError) })
        .and_then(|r| r)
        .map_err(rhai_err)?;
    Ok(K8sDaemonSet { api, obj: d })
}

impl K8sDaemonSet {
    /// Condition matching when `number_available` reached `desired_number_scheduled`.
    #[must_use]
    pub fn is_deamonset_available() -> impl Condition<DaemonSet> {
        |obj: Option<&DaemonSet>| {
            if let Some(ds) = &obj
                && let Some(s) = &ds.status
            {
                return s.desired_number_scheduled == s.number_available.unwrap_or(0);
            }
            false
        }
    }

    /// Fetches a `DaemonSet` by namespace and name (`new_deamonset` entry point in Rhai).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::KubeError`] if the API call fails.
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn get_deamonset(namespace: String, name: String) -> RhaiRes<K8sDaemonSet> {
        fetch_daemonset(&Context::Global, &namespace, &name)
    }

    /// Metadata rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_metadata(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.metadata).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Spec rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_spec(&mut self) -> RhaiRes<Dynamic> {
        let v = serde_json::to_string(&self.obj.spec).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Status rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_status(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.status).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Waits up to `timeout` seconds until all desired pods are available.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// Transient watch errors are retried with backoff (shared `wait_object` helper,
    /// k8s.sdd `Must`).
    pub fn wait_available(&mut self, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            Self::is_deamonset_available(),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }
}

/// Typed `StatefulSet` handle fetched from a namespace (`K8sStatefulSet` in Rhai).
#[derive(Clone, Debug)]
pub struct K8sStatefulSet {
    /// Namespace-scoped API handle for this `StatefulSet`.
    pub api: Api<StatefulSet>,
    /// The `StatefulSet` as fetched.
    pub obj: StatefulSet,
}

/// Fetches a `StatefulSet` by namespace and name — internal, takes the context to read
/// from (k8s.sdd issue #79). Body of [`K8sStatefulSet::get_sts`].
fn fetch_statefulset(ctx: &Context, namespace: &str, name: &str) -> RhaiRes<K8sStatefulSet> {
    // Un seul `Api` construit (k8s.sdd `Must`, nettoyage) ; `ns` vide traité comme
    // absent (Scenario « workloads », l. 674-677 — voir `fetch_daemonset`).
    let api: Api<StatefulSet> = match normalize_ns(Some(namespace.to_string())) {
        Some(ns) => Api::namespaced(ctx.client(), &ns),
        None => Api::all(ctx.client()),
    };
    let d = crate::rt::block_on(async { api.get(name).await.map_err(Error::KubeError) })
        .and_then(|r| r)
        .map_err(rhai_err)?;
    Ok(K8sStatefulSet { api, obj: d })
}

impl K8sStatefulSet {
    /// Condition matching when `available_replicas` reached `spec.replicas` (defaults 1/0).
    #[must_use]
    pub fn is_sts_available() -> impl Condition<StatefulSet> {
        |obj: Option<&StatefulSet>| {
            if let Some(sts) = &obj
                && let Some(spec) = &sts.spec
                && let Some(s) = &sts.status
            {
                return spec.replicas.unwrap_or(1) == s.available_replicas.unwrap_or(0);
            }
            false
        }
    }

    /// Fetches a `StatefulSet` by namespace and name (`get_statefulset` entry point in Rhai).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::KubeError`] if the API call fails.
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn get_sts(namespace: String, name: String) -> RhaiRes<K8sStatefulSet> {
        fetch_statefulset(&Context::Global, &namespace, &name)
    }

    /// Metadata rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_metadata(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.metadata).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Spec rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_spec(&mut self) -> RhaiRes<Dynamic> {
        let v = serde_json::to_string(&self.obj.spec).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Status rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_status(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.status).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Waits up to `timeout` seconds until `available_replicas` reaches the desired count.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// Transient watch errors are retried with backoff (shared `wait_object` helper,
    /// k8s.sdd `Must`).
    pub fn wait_available(&mut self, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            Self::is_sts_available(),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }
}

/// Typed `Deployment` handle fetched from a namespace (`K8sDeploy` in Rhai).
#[derive(Clone, Debug)]
pub struct K8sDeploy {
    /// Namespace-scoped API handle for this Deployment.
    pub api: Api<Deployment>,
    /// The Deployment as fetched.
    pub obj: Deployment,
}

/// Fetches a `Deployment` by namespace and name — internal, takes the context to read
/// from (k8s.sdd issue #79). Body of [`K8sDeploy::get_deployment`].
fn fetch_deployment(ctx: &Context, namespace: &str, name: &str) -> RhaiRes<K8sDeploy> {
    // Un seul `Api` construit (k8s.sdd `Must`, nettoyage) ; `ns` vide traité comme
    // absent (Scenario « workloads », l. 674-677 — voir `fetch_daemonset`).
    let api: Api<Deployment> = match normalize_ns(Some(namespace.to_string())) {
        Some(ns) => Api::namespaced(ctx.client(), &ns),
        None => Api::all(ctx.client()),
    };
    let d = crate::rt::block_on(async { api.get(name).await.map_err(Error::KubeError) })
        .and_then(|r| r)
        .map_err(rhai_err)?;
    Ok(K8sDeploy { api, obj: d })
}

impl K8sDeploy {
    /// Condition matching when the `Available` status condition is `"True"`.
    #[must_use]
    pub fn is_deploy_available() -> impl Condition<Deployment> {
        |obj: Option<&Deployment>| {
            if let Some(job) = &obj
                && let Some(s) = &job.status
                && let Some(conds) = &s.conditions
                && let Some(pcond) = conds.iter().find(|c| c.type_ == "Available")
            {
                return pcond.status == "True";
            }
            false
        }
    }

    /// Fetches a `Deployment` by namespace and name (Rhai `get_deployment` entry point).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::KubeError`] if the API call fails.
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn get_deployment(namespace: String, name: String) -> RhaiRes<K8sDeploy> {
        fetch_deployment(&Context::Global, &namespace, &name)
    }

    /// Metadata rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_metadata(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.metadata).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Spec rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_spec(&mut self) -> RhaiRes<Dynamic> {
        let v = serde_json::to_string(&self.obj.spec).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Status rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_status(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.status).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Waits up to `timeout` seconds until the `Available` condition turns `"True"`.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// Transient watch errors are retried with backoff (shared `wait_object` helper,
    /// k8s.sdd `Must`).
    pub fn wait_available(&mut self, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            Self::is_deploy_available(),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }
}

/// Typed `Job` handle fetched from a namespace (`K8sJob` in Rhai).
#[derive(Clone, Debug)]
pub struct K8sJob {
    /// Namespace-scoped API handle for this Job.
    pub api: Api<Job>,
    /// The Job as fetched.
    pub obj: Job,
}

/// Fetches a `Job` by namespace and name — internal, takes the context to read from
/// (k8s.sdd issue #79). Body of [`K8sJob::get_job`].
fn fetch_job(ctx: &Context, namespace: &str, name: &str) -> RhaiRes<K8sJob> {
    // Un seul `Api` construit (k8s.sdd `Must`, nettoyage) ; `ns` vide traité comme
    // absent (Scenario « workloads », l. 674-677 — voir `fetch_daemonset`).
    let api: Api<Job> = match normalize_ns(Some(namespace.to_string())) {
        Some(ns) => Api::namespaced(ctx.client(), &ns),
        None => Api::all(ctx.client()),
    };
    let j = crate::rt::block_on(async { api.get(name).await.map_err(Error::KubeError) })
        .and_then(|r| r)
        .map_err(rhai_err)?;
    Ok(K8sJob { api, obj: j })
}

impl K8sJob {
    /// Fetches a `Job` by namespace and name (Rhai `get_job` entry point).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::KubeError`] if the API call fails.
    #[allow(clippy::needless_pass_by_value)] // signature imposée par l'API Rhai (vyvil-core.sdd)
    pub fn get_job(namespace: String, name: String) -> RhaiRes<K8sJob> {
        fetch_job(&Context::Global, &namespace, &name)
    }

    /// Metadata rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_metadata(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.metadata).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Spec rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_spec(&mut self) -> RhaiRes<Dynamic> {
        let v = serde_json::to_string(&self.obj.spec).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Status rendered as a Rhai value (JSON string round-trip).
    ///
    /// # Errors
    ///
    /// Returns a Rhai error wrapping [`Error::SerializationError`].
    pub fn get_status(&mut self) -> RhaiRes<Dynamic> {
        let v =
            serde_json::to_string(&self.obj.status).map_err(|e| rhai_err(Error::SerializationError(e)))?;
        serde_json::from_str(&v).map_err(|e| rhai_err(Error::SerializationError(e)))
    }

    /// Waits up to `timeout` seconds for the Job's `Completed` condition.
    ///
    /// # Errors
    ///
    /// Returns a Rhai error if `timeout` elapses ([`Error::Elapsed`]), the object is
    /// deleted mid-wait, or the watch fails definitively ([`Error::KubeWaitError`]).
    /// Transient watch errors are retried with backoff (shared `wait_object` helper,
    /// k8s.sdd `Must`).
    pub fn wait_done(&mut self, timeout: i64) -> RhaiRes<()> {
        let name = self.obj.name_any();
        crate::rt::block_on(wait_object(
            self.api.clone(),
            &name,
            timeout_duration(timeout),
            conditions::is_job_completed(),
        ))
        .and_then(|r| r)
        .map_err(rhai_err)
    }
}

// ── Rhai registration ────────────────────────────────────────────────────────
//
// Motif double cible (k8s.sdd, issues #19 et #20) — reproduction du pilote de
// ./engine.rs, ses auxiliaires `Target`/`register_at`/`register_get_at`/
// `register_type_at` étant centralisés dans ./engine.rs (`pub(crate)`) et importés
// ici. Chaque groupe est défini
// UNE seule fois, dans sa fonction `*_fns`, comme une liste d'enregistrements (nom,
// fonction, noms des paramètres et commentaire `///` sous `metadata`). La même liste
// s'applique soit directement à un Engine — l'enregistreur, les fonctions tombent dans
// l'espace de noms global de l'engine et @rhai::Engine::gen_fn_signatures les voit
// comme avant le motif, sans module global intermédiaire (c'est explicitement pour
// cela que l'enregistreur n'emprunte pas le jumeau) —, soit à un Module dans ce même
// espace de noms global : le jumeau, enregistrable par
// @rhai::Engine::register_static_module sous le nom que choisit le consommateur.
//
// Les quatre familles d'enregistrements du `Must` s'expriment dans le Module, sans
// écart à remonter : TYPE par @rhai::Engine::register_type_with_name /
// @rhai::Module::set_custom_type (précédent chrono/semver/hashes/oci), ACCESSEUR
// (`register_get` des macros) par @rhai::FuncRegistration::new_getter — même nom
// interne `get$…`, posé sous l'espace de noms global des deux côtés —, méthodes et
// constructeurs comme fonctions du namespace global, objet en premier argument.
// Les macros @crate::register_k8s_object/@crate::register_k8s_generic/
// @crate::register_k8s_raw restent publiées inchangées : surface stable pour les
// types custom en aval (vynil) et rejouées en tests par ./k8s_mock.rs ; les enregistreurs ne
// les emploient plus, leur définition unique est la liste `*_fns`.

/// The `data` getter of `DynamicObject` (cloned, never the live map).
fn dynamic_object_data(obj: &mut DynamicObject) -> Dynamic {
    Dynamic::from(obj.data.clone())
}

/// Registers the whole `k8s` group on `engine` (`K8sGeneric`, `K8sObject`, `DynamicObject`, `K8sRaw` and
/// the typed workloads `K8sDeploy`, `K8sDaemonSet`, `K8sStatefulSet`, `K8sJob`): one list of entries,
/// `k8s_fns`. Free names are the historical ones here (`k8s_resource`, `new_k8s_raw`,
/// `update_k8s_crd_cache`); methods keep their names.
///
/// Module twin: [`k8s_module`] — same list of registrations, same semantics.
pub fn k8s_rhai_register(engine: &mut Engine) {
    k8s_fns(&mut Target::Engine(engine), &Context::Global);
}

/// Module twin of [`k8s_rhai_register`] (issue #19): the same types and functions, under the
/// global namespace of a fresh [`Module`], registrable by [`Engine::register_static_module`]
/// under the name the consumer picks. Free names are short here (`resource`, `new_raw`,
/// `update_crd_cache`, `get_job`…), qualified only; methods keep their names. A twin that
/// drifts from its registrar is a defect: both share the single `k8s_fns` list.
#[must_use]
pub fn k8s_module() -> Module {
    let mut module = Module::new();
    k8s_fns(&mut Target::Module(&mut module), &Context::Global);
    module
}

/// Instance twin of [`k8s_module`] (issue #79): the SAME single list of registrations,
/// the same short names and the same semantics, but the free functions capture
/// `context` — every request (discovery included) goes through the client it was built
/// with, with NO fallback on the statics or the global providers. The methods keep
/// their names and operate on the handles, which carry their own context.
#[must_use]
pub fn k8s_module_with(context: K8sContext) -> Module {
    let mut module = Module::new();
    let ctx = context.into_context();
    k8s_fns(&mut Target::Module(&mut module), &ctx);
    module
}

/// The whole `k8s` group defined once (motif double cible): the `K8sGeneric` group, the `K8sRaw`
/// group and the typed workloads group, in that order. The free-function entries capture
/// `ctx` (the two global entry points pass [`Context::Global`], [`k8s_module_with`] the
/// instance context — issue #79); names, parameters and comments stay identical on all
/// three faces.
fn k8s_fns(target: &mut Target<'_>, ctx: &Context) {
    k8sgeneric_fns(target, ctx);
    k8sraw_fns(target, ctx);
    k8sworkload_fns(target, ctx);
}

/// The `K8sGeneric` group defined once (motif double cible): three type entries, the
/// getters and the functions, each with its parameter names and its `///` comment
/// (both under `metadata` only). The group is too big for one list (pedantic
/// `too_many_lines`); the sub-lists below keep it a single definition per entry.
fn k8sgeneric_fns(target: &mut Target<'_>, ctx: &Context) {
    k8sgeneric_dynamicobject_fns(target);
    k8sgeneric_object_fns(target);
    k8sgeneric_handle_fns(target, ctx);
    k8sgeneric_reads_fns(target);
    k8sgeneric_writes_fns(target);
}

/// The `DynamicObject` type entry and its `data` getter.
fn k8sgeneric_dynamicobject_fns(target: &mut Target<'_>) {
    register_type_at::<DynamicObject>(target, "DynamicObject");
    register_get_at(
        target,
        "data",
        &["/// Cloned `data` map of the dynamic object, as a Rhai value."],
        &["obj: &mut DynamicObject", "Dynamic"],
        dynamic_object_data,
    );
}

/// The `K8sObject` type entry, its three getters, `delete` and the six waits.
fn k8sgeneric_object_fns(target: &mut Target<'_>) {
    register_type_at::<K8sObject>(target, "K8sObject");
    register_get_at(
        target,
        "kind",
        &["/// Runtime kind of the object's type meta; empty string when absent (list items)."],
        &["obj: &mut K8sObject", "string"],
        K8sObject::get_kind,
    );
    register_get_at(
        target,
        "original_kind",
        &["/// Kind resolved when the handle was built; the reliable one."],
        &["obj: &mut K8sObject", "string"],
        K8sObject::original_kind,
    );
    register_get_at(
        target,
        "metadata",
        &["/// The object's `metadata` as a Rhai value."],
        &["obj: &mut K8sObject", "Dynamic"],
        K8sObject::get_metadata,
    );
    register_at(
        target,
        "delete",
        &["/// Deletes the object with Foreground propagation."],
        &["obj: &mut K8sObject"],
        K8sObject::rhai_delete,
    );
    register_at(
        target,
        "wait_condition",
        &["/// Waits until status.conditions[type=condition].status is \"True\", up to `timeout` seconds."],
        &["obj: &mut K8sObject", "condition: string", "timeout: i64"],
        K8sObject::wait_condition,
    );
    register_at(
        target,
        "wait_status",
        &["/// Waits until the boolean `status.<prop>` is true, up to `timeout` seconds."],
        &["obj: &mut K8sObject", "prop: string", "timeout: i64"],
        K8sObject::wait_status,
    );
    register_at(
        target,
        "wait_status_prop",
        &["/// Waits until the non-boolean `status.<prop>` carries a truthy value, up to `timeout` seconds."],
        &["obj: &mut K8sObject", "prop: string", "timeout: i64"],
        K8sObject::wait_status_prop,
    );
    register_at(
        target,
        "wait_status_string",
        &["/// Waits until `status.<prop>` equals the string `value`, up to `timeout` seconds."],
        &[
            "obj: &mut K8sObject",
            "prop: string",
            "value: string",
            "timeout: i64",
        ],
        K8sObject::wait_status_string,
    );
    register_at(
        target,
        "wait_for",
        &[
            "/// Waits until `predicate` (evaluated on the full object at each watch event) returns true, up to `timeout` seconds.",
        ],
        &["obj: &mut K8sObject", "predicate: Fn", "timeout: i64"],
        K8sObject::wait_for,
    );
    register_at(
        target,
        "wait_deleted",
        &["/// Waits until this object's uid is observed as deleted, up to `timeout` seconds."],
        &["obj: &mut K8sObject", "timeout: i64"],
        K8sObject::rhai_wait_deleted,
    );
}

/// The `K8sGeneric` type entry, its three `k8s_resource` constructors and the cache
/// refresher. The free entries capture `ctx` (issue #79): the global faces resolve
/// through [`Context::Global`], the instance faces through the context of
/// [`k8s_module_with`].
fn k8sgeneric_handle_fns(target: &mut Target<'_>, ctx: &Context) {
    register_type_at::<K8sGeneric>(target, "K8sGeneric");
    register_free_at(
        target,
        "k8s_resource",
        "resource",
        &[
            "/// Resolves `name` (kind or plural, any case) as an all-namespaces handle; never fails on an unresolved kind.",
        ],
        &["name: string", "K8sGeneric"],
        {
            let ctx = ctx.clone();
            move |name: String| -> RhaiRes<K8sGeneric> {
                resolve(&ctx, name.as_str(), None).map_err(rhai_err)
            }
        },
    );
    register_free_at(
        target,
        "k8s_resource",
        "resource",
        &["/// Resolves `name` within namespace `ns` (empty treated as absent; no `default` ever)."],
        &["name: string", "ns: string", "K8sGeneric"],
        {
            let ctx = ctx.clone();
            move |name: String, ns: String| -> RhaiRes<K8sGeneric> {
                resolve(&ctx, name.as_str(), Some(ns)).map_err(rhai_err)
            }
        },
    );
    register_free_at(
        target,
        "k8s_resource",
        "resource",
        &[
            "/// Resolves `name` by `api_version` (group split on '/'; without '/', the version is ignored) in `ns`.",
        ],
        &["api_version: string", "name: string", "ns: string", "K8sGeneric"],
        {
            let ctx = ctx.clone();
            move |api_version: String, name: String, ns: String| -> RhaiRes<K8sGeneric> {
                resolve_group_ns(&ctx, &api_version, name.as_str(), ns.as_str()).map_err(rhai_err)
            }
        },
    );
    register_at(
        target,
        "list",
        &["/// Lists the resource: the complete docobject, unpaged."],
        &["h: &mut K8sGeneric", "Dynamic"],
        K8sGeneric::rhai_list,
    );
    register_at(
        target,
        "list",
        &[
            "/// Lists with a label selector string passed verbatim to the server (invalid selectors fail server-side).",
        ],
        &["h: &mut K8sGeneric", "labels: string", "Dynamic"],
        K8sGeneric::rhai_list_labels,
    );
    register_free_at(
        target,
        "update_k8s_crd_cache",
        "update_crd_cache",
        &[
            "/// Rediscovers and replaces the cached discovery; the old cache is kept on failure or 60 s timeout.",
        ],
        &[],
        {
            let ctx = ctx.clone();
            move || ctx.refresh_cache()
        },
    );
}

/// The `K8sGeneric` read face: meta list, gets (a 404 is an error everywhere).
fn k8sgeneric_reads_fns(target: &mut Target<'_>) {
    register_at(
        target,
        "list_meta",
        &["/// Lists the PartialObjectMeta of the resource (complete docobject list)."],
        &["h: &mut K8sGeneric", "Dynamic"],
        K8sGeneric::rhai_list_meta,
    );
    register_at(
        target,
        "get",
        &["/// Gets `name` as the complete docobject; a 404 is an error, never None."],
        &["h: &mut K8sGeneric", "name: string", "Dynamic"],
        K8sGeneric::rhai_get,
    );
    register_at(
        target,
        "get_meta",
        &["/// Gets the PartialObjectMeta of `name`; a 404 is an error."],
        &["h: &mut K8sGeneric", "name: string", "Dynamic"],
        K8sGeneric::rhai_get_meta,
    );
    register_at(
        target,
        "get_obj",
        &["/// Gets a `K8sObject` handle bound to `name`."],
        &["h: &mut K8sGeneric", "name: string", "K8sObject"],
        K8sGeneric::rhai_get_obj,
    );
}

/// The `K8sGeneric` write face (SSA forced for `patch`/`apply`, PUT for `replace`,
/// Foreground for `delete`), plus `exist` and the `scope` getter.
fn k8sgeneric_writes_fns(target: &mut Target<'_>) {
    register_at(
        target,
        "delete",
        &["/// Deletes `name` with Foreground propagation; a 404 is an error."],
        &["h: &mut K8sGeneric", "name: string"],
        K8sGeneric::rhai_delete,
    );
    register_at(
        target,
        "create",
        &["/// Creates `data`, with `metadata.labels`/`ownerReferences` injected per the context providers."],
        &["h: &mut K8sGeneric", "data: Dynamic", "Dynamic"],
        K8sGeneric::rhai_create,
    );
    register_at(
        target,
        "replace",
        &["/// PUTs `data` as `name` without reading the resourceVersion; a 409 conflict surfaces as is."],
        &["h: &mut K8sGeneric", "name: string", "data: Dynamic", "Dynamic"],
        K8sGeneric::rhai_replace,
    );
    register_at(
        target,
        "patch",
        &[
            "/// Server-side applies `data` to `name`: forced SSA, fieldManager = client name; no other patch kind exists.",
        ],
        &["h: &mut K8sGeneric", "name: string", "data: Dynamic", "Dynamic"],
        K8sGeneric::rhai_patch,
    );
    register_at(
        target,
        "apply",
        &[
            "/// Server-side applies `data` to `name`; an immutable-`Job` error on a completed Job returns the current object.",
        ],
        &["h: &mut K8sGeneric", "name: string", "data: Dynamic", "Dynamic"],
        K8sGeneric::rhai_apply,
    );
    register_at(
        target,
        "exist",
        &[
            "/// True when discovery resolved this kind at construction; says NOTHING about the object existing.",
        ],
        &["h: &mut K8sGeneric", "Dynamic"],
        K8sGeneric::rhai_exist,
    );
    register_get_at(
        target,
        "scope",
        &["/// `\"cluster\"` or `\"namespace\"` per the resolved resource's scope."],
        &["h: &mut K8sGeneric", "string"],
        K8sGeneric::rhai_get_scope,
    );
}

/// The `K8sRaw` group defined once (motif double cible). `get_api_version` is RENAMED
/// `get_cluster_version` in script (no alias — the script name is the contract). The
/// `new_raw` entry captures `ctx` (issue #79): the global face binds [`RAW_CLIENT`],
/// the instance face binds the client of [`k8s_module_with`].
fn k8sraw_fns(target: &mut Target<'_>, ctx: &Context) {
    register_type_at::<K8sRaw>(target, "K8sRaw");
    register_free_at(
        target,
        "new_k8s_raw",
        "new_raw",
        &["/// Builds a `K8sRaw` bound to the shared raw client."],
        &["K8sRaw"],
        {
            let ctx = ctx.clone();
            move || K8sRaw {
                client: ctx.raw_client(),
            }
        },
    );
    register_at(
        target,
        "get_url",
        &[
            "/// GETs `url` verbatim (relative or absolute) and returns the JSON body only; a non-2xx is an error.",
        ],
        &["raw: &mut K8sRaw", "url: string", "Dynamic"],
        K8sRaw::rhai_get_url,
    );
    register_at(
        target,
        "get_cluster_version",
        &[
            "/// GETs `/version` and returns the JSON body (script name of the API-version endpoint; no `get_api_version` alias).",
        ],
        &["raw: &mut K8sRaw", "Dynamic"],
        K8sRaw::rhai_get_api_version,
    );
    register_at(
        target,
        "get_api_resources",
        &[
            "/// GETs `/apis` raw with the discovery Accept header — the discovery cache is NOT consulted, nothing is filtered.",
        ],
        &["raw: &mut K8sRaw", "Dynamic"],
        K8sRaw::rhai_get_api_resources,
    );
}

/// The typed workloads group defined once (motif double cible): four types, each with
/// one constructor (ns and name mandatory, NO `default` namespace — and the locked
/// typo `get_deamonset`), three getters and one wait. One sub-list per type (pedantic
/// `too_many_lines`); the entries stay a single definition. The constructors capture
/// `ctx` (issue #79): the global faces fetch through [`Context::Global`], the instance
/// faces through the context of [`k8s_module_with`].
fn k8sworkload_fns(target: &mut Target<'_>, ctx: &Context) {
    k8sworkload_deploy_fns(target, ctx);
    k8sworkload_daemonset_fns(target, ctx);
    k8sworkload_statefulset_fns(target, ctx);
    k8sworkload_job_fns(target, ctx);
}

/// The `K8sDeploy` type entry and its surface.
fn k8sworkload_deploy_fns(target: &mut Target<'_>, ctx: &Context) {
    register_type_at::<K8sDeploy>(target, "K8sDeploy");
    register_free_at(
        target,
        "get_deployment",
        "get_deployment",
        &["/// Fetches the Deployment `name` in `namespace` (empty namespace treated as absent)."],
        &["namespace: string", "name: string", "K8sDeploy"],
        {
            let ctx = ctx.clone();
            move |namespace: String, name: String| -> RhaiRes<K8sDeploy> {
                fetch_deployment(&ctx, &namespace, &name)
            }
        },
    );
    register_get_at(
        target,
        "metadata",
        &["/// The Deployment's metadata rendered via JSON; absent → unit."],
        &["d: &mut K8sDeploy", "Dynamic"],
        K8sDeploy::get_metadata,
    );
    register_get_at(
        target,
        "spec",
        &["/// The Deployment's spec rendered via JSON; absent → unit."],
        &["d: &mut K8sDeploy", "Dynamic"],
        K8sDeploy::get_spec,
    );
    register_get_at(
        target,
        "status",
        &["/// The Deployment's status rendered via JSON; absent → unit."],
        &["d: &mut K8sDeploy", "Dynamic"],
        K8sDeploy::get_status,
    );
    register_at(
        target,
        "wait_available",
        &[
            "/// Waits until an `Available` status condition reads \"True\" (first match wins), up to `timeout` seconds.",
        ],
        &["d: &mut K8sDeploy", "timeout: i64"],
        K8sDeploy::wait_available,
    );
}

/// The `K8sDaemonSet` type entry and its surface (constructor under the locked typo).
fn k8sworkload_daemonset_fns(target: &mut Target<'_>, ctx: &Context) {
    register_type_at::<K8sDaemonSet>(target, "K8sDaemonSet");
    register_free_at(
        target,
        "get_deamonset",
        "get_deamonset",
        &[
            "/// Fetches the DaemonSet `name` in `namespace` (typo locked; empty namespace treated as absent).",
        ],
        &["namespace: string", "name: string", "K8sDaemonSet"],
        {
            let ctx = ctx.clone();
            move |namespace: String, name: String| -> RhaiRes<K8sDaemonSet> {
                fetch_daemonset(&ctx, &namespace, &name)
            }
        },
    );
    register_get_at(
        target,
        "metadata",
        &["/// The DaemonSet's metadata rendered via JSON; absent → unit."],
        &["ds: &mut K8sDaemonSet", "Dynamic"],
        K8sDaemonSet::get_metadata,
    );
    register_get_at(
        target,
        "spec",
        &["/// The DaemonSet's spec rendered via JSON; absent → unit."],
        &["ds: &mut K8sDaemonSet", "Dynamic"],
        K8sDaemonSet::get_spec,
    );
    register_get_at(
        target,
        "status",
        &["/// The DaemonSet's status rendered via JSON; absent → unit."],
        &["ds: &mut K8sDaemonSet", "Dynamic"],
        K8sDaemonSet::get_status,
    );
    register_at(
        target,
        "wait_available",
        &[
            "/// Waits until desired_number_scheduled == number_available (absence = false), up to `timeout` seconds.",
        ],
        &["ds: &mut K8sDaemonSet", "timeout: i64"],
        K8sDaemonSet::wait_available,
    );
}

/// The `K8sStatefulSet` type entry and its surface.
fn k8sworkload_statefulset_fns(target: &mut Target<'_>, ctx: &Context) {
    register_type_at::<K8sStatefulSet>(target, "K8sStatefulSet");
    register_free_at(
        target,
        "get_statefulset",
        "get_statefulset",
        &["/// Fetches the StatefulSet `name` in `namespace` (empty namespace treated as absent)."],
        &["namespace: string", "name: string", "K8sStatefulSet"],
        {
            let ctx = ctx.clone();
            move |namespace: String, name: String| -> RhaiRes<K8sStatefulSet> {
                fetch_statefulset(&ctx, &namespace, &name)
            }
        },
    );
    register_get_at(
        target,
        "metadata",
        &["/// The StatefulSet's metadata rendered via JSON; absent → unit."],
        &["sts: &mut K8sStatefulSet", "Dynamic"],
        K8sStatefulSet::get_metadata,
    );
    register_get_at(
        target,
        "spec",
        &["/// The StatefulSet's spec rendered via JSON; absent → unit."],
        &["sts: &mut K8sStatefulSet", "Dynamic"],
        K8sStatefulSet::get_spec,
    );
    register_get_at(
        target,
        "status",
        &["/// The StatefulSet's status rendered via JSON; absent → unit."],
        &["sts: &mut K8sStatefulSet", "Dynamic"],
        K8sStatefulSet::get_status,
    );
    register_at(
        target,
        "wait_available",
        &["/// Waits until spec.replicas (absent counts 1) == available_replicas, up to `timeout` seconds."],
        &["sts: &mut K8sStatefulSet", "timeout: i64"],
        K8sStatefulSet::wait_available,
    );
}

/// The `K8sJob` type entry and its surface (`wait_done`, not `wait_available`).
fn k8sworkload_job_fns(target: &mut Target<'_>, ctx: &Context) {
    register_type_at::<K8sJob>(target, "K8sJob");
    register_free_at(
        target,
        "get_job",
        "get_job",
        &["/// Fetches the Job `name` in `namespace` (empty namespace treated as absent)."],
        &["namespace: string", "name: string", "K8sJob"],
        {
            let ctx = ctx.clone();
            move |namespace: String, name: String| -> RhaiRes<K8sJob> { fetch_job(&ctx, &namespace, &name) }
        },
    );
    register_get_at(
        target,
        "metadata",
        &["/// The Job's metadata rendered via JSON; absent → unit."],
        &["j: &mut K8sJob", "Dynamic"],
        K8sJob::get_metadata,
    );
    register_get_at(
        target,
        "spec",
        &["/// The Job's spec rendered via JSON; absent → unit."],
        &["j: &mut K8sJob", "Dynamic"],
        K8sJob::get_spec,
    );
    register_get_at(
        target,
        "status",
        &["/// The Job's status rendered via JSON; absent → unit."],
        &["j: &mut K8sJob", "Dynamic"],
        K8sJob::get_status,
    );
    register_at(
        target,
        "wait_done",
        &[
            "/// Waits until the Job is completed (condition Complete=True or status.completionTime set), up to `timeout` seconds.",
        ],
        &["j: &mut K8sJob", "timeout: i64"],
        K8sJob::wait_done,
    );
}

// ── Macros ───────────────────────────────────────────────────────────────────

/// Registers `$type` as the Rhai type `"K8sObject"`: kind/metadata getters plus `delete` and
/// the `wait_*` methods.
#[macro_export]
macro_rules! register_k8s_object {
    ($engine:expr, $type:ty) => {{
        let _delete: fn(&mut $type) -> $crate::RhaiRes<()> = <$type>::rhai_delete;
        let _wait_deleted: fn(&mut $type, i64) -> $crate::RhaiRes<()> = <$type>::rhai_wait_deleted;
        let _get_kind: fn(&mut $type) -> String = <$type>::get_kind;
        let _original_kind: fn(&mut $type) -> String = <$type>::original_kind;
        let _get_metadata: fn(&mut $type) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::get_metadata;
        let _wait_condition: fn(&mut $type, String, i64) -> $crate::RhaiRes<()> = <$type>::wait_condition;
        let _wait_status: fn(&mut $type, String, i64) -> $crate::RhaiRes<()> = <$type>::wait_status;
        let _wait_status_prop: fn(&mut $type, String, i64) -> $crate::RhaiRes<()> = <$type>::wait_status_prop;
        let _wait_status_string: fn(&mut $type, String, String, i64) -> $crate::RhaiRes<()> =
            <$type>::wait_status_string;
        $engine
            .register_type_with_name::<$type>("K8sObject")
            .register_get("kind", _get_kind)
            .register_get("original_kind", _original_kind)
            .register_get("metadata", _get_metadata)
            .register_fn("delete", _delete)
            .register_fn("wait_condition", _wait_condition)
            .register_fn("wait_status", _wait_status)
            .register_fn("wait_status_prop", _wait_status_prop)
            .register_fn("wait_status_string", _wait_status_string)
            .register_fn("wait_for", <$type>::wait_for)
            .register_fn("wait_deleted", _wait_deleted)
    }};
}

/// Registers `$type` as the Rhai type `"K8sGeneric"`: the three `k8s_resource` constructors
/// (`$new_global`, `$new_ns`, `$new_group_ns`) plus CRUD/list/scope methods. Takes `$obj_type`
/// as the object type returned by `get_obj`.
#[macro_export]
macro_rules! register_k8s_generic {
    ($engine:expr, $type:ty, $obj_type:ty,
     $new_global:expr, $new_ns:expr, $new_group_ns:expr) => {{
        let _scope: fn(&mut $type) -> String = <$type>::rhai_get_scope;
        let _exist: fn(&mut $type) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_exist;
        let _list: fn(&mut $type) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_list;
        let _list_labels: fn(&mut $type, String) -> $crate::RhaiRes<rhai::Dynamic> =
            <$type>::rhai_list_labels;
        let _list_meta: fn(&mut $type) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_list_meta;
        let _get: fn(&mut $type, String) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_get;
        let _get_meta: fn(&mut $type, String) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_get_meta;
        let _get_obj: fn(&mut $type, String) -> $crate::RhaiRes<$obj_type> = <$type>::rhai_get_obj;
        let _delete: fn(&mut $type, String) -> $crate::RhaiRes<()> = <$type>::rhai_delete;
        let _create: fn(&mut $type, rhai::Dynamic) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_create;
        let _replace: fn(&mut $type, String, rhai::Dynamic) -> $crate::RhaiRes<rhai::Dynamic> =
            <$type>::rhai_replace;
        let _patch: fn(&mut $type, String, rhai::Dynamic) -> $crate::RhaiRes<rhai::Dynamic> =
            <$type>::rhai_patch;
        let _apply: fn(&mut $type, String, rhai::Dynamic) -> $crate::RhaiRes<rhai::Dynamic> =
            <$type>::rhai_apply;
        $engine
            .register_type_with_name::<$type>("K8sGeneric")
            .register_fn("k8s_resource", $new_global)
            .register_fn("k8s_resource", $new_ns)
            .register_fn("k8s_resource", $new_group_ns)
            .register_fn("list", _list)
            .register_fn("list", _list_labels)
            .register_fn("update_k8s_crd_cache", $crate::k8s::update_cache)
            .register_fn("list_meta", _list_meta)
            .register_fn("get", _get)
            .register_fn("get_meta", _get_meta)
            .register_fn("get_obj", _get_obj)
            .register_fn("delete", _delete)
            .register_fn("create", _create)
            .register_fn("replace", _replace)
            .register_fn("patch", _patch)
            .register_fn("apply", _apply)
            .register_fn("exist", _exist)
            .register_get("scope", _scope)
    }};
}

/// Registers `$type` as the Rhai type `"K8sRaw"` with the `$new` constructor and the
/// `get_url` / `get_cluster_version` / `get_api_resources` methods.
#[macro_export]
macro_rules! register_k8s_raw {
    ($engine:expr, $type:ty, $new:expr) => {{
        let _get_url: fn(&mut $type, String) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_get_url;
        let _get_version: fn(&mut $type) -> $crate::RhaiRes<rhai::Dynamic> = <$type>::rhai_get_api_version;
        let _get_api_resources: fn(&mut $type) -> $crate::RhaiRes<rhai::Dynamic> =
            <$type>::rhai_get_api_resources;
        $engine
            .register_type_with_name::<$type>("K8sRaw")
            .register_fn("new_k8s_raw", $new)
            .register_fn("get_url", _get_url)
            .register_fn("get_cluster_version", _get_version)
            .register_fn("get_api_resources", _get_api_resources)
    }};
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn discovery_excludes_aggregated_keeps_local_apiservices() {
        let aggregated = serde_json::json!({
            "group": "metrics.k8s.io",
            "service": { "name": "metrics-server", "namespace": "kube-system" }
        });
        assert_eq!(
            aggregated_apiservice_group(&aggregated),
            Some("metrics.k8s.io".to_string())
        );

        let local_null = serde_json::json!({ "group": "storage.k8s.io", "service": null });
        assert_eq!(aggregated_apiservice_group(&local_null), None);
        let local_absent = serde_json::json!({ "group": "apps" });
        assert_eq!(aggregated_apiservice_group(&local_absent), None);

        let empty_group = serde_json::json!({ "group": "", "service": { "name": "x" } });
        assert_eq!(aggregated_apiservice_group(&empty_group), None);
    }

    // Contrat unifié « Job terminé » (k8s.sdd Must, décision actée) : `status.succeeded > 0`
    // seul ne suffit plus — Scenario « apply replie un Job immuable déjà complet » : avec
    // `completions: 3`, sans condition `Complete` ni completionTime, l'erreur d'apply reste
    // telle quelle (« un Job à completions multiples encore actif ne doit pas voir son
    // erreur d'apply masquée »).
    #[test]
    fn test_job_is_completed_succeeded_alone_not_completed() {
        let data = serde_json::json!({"spec": {"completions": 3}, "status": {"succeeded": 1}});
        assert!(!job_is_completed(&data));
    }

    #[test]
    fn test_job_is_completed_zero_succeeded() {
        let data = serde_json::json!({"status": {"succeeded": 0}});
        assert!(!job_is_completed(&data));
    }

    #[test]
    fn test_job_is_completed_completion_time() {
        let data = serde_json::json!({"status": {"completionTime": "2024-01-01T00:00:00Z"}});
        assert!(job_is_completed(&data));
    }

    // Vrai si la condition `Complete` a `status: "True"` (k8s.sdd Must, décision actée).
    #[test]
    fn test_job_is_completed_complete_condition_true() {
        let data = serde_json::json!({"status": {"conditions": [{"type": "Complete", "status": "True"}]}});
        assert!(job_is_completed(&data));
    }

    // La disjonction est indépendante : `Complete=False` n'invalide pas la branche
    // `completionTime` présent.
    #[test]
    fn test_job_is_completed_complete_false_with_completion_time() {
        let data = serde_json::json!({"status": {
            "conditions": [{"type": "Complete", "status": "False"}],
            "completionTime": "2024-01-01T00:00:00Z"
        }});
        assert!(job_is_completed(&data));
    }

    // Scenario k8s.sdd : « status.conditions Complete=False sans completionTime → l'erreur
    // @variant-Error::KubeError reste telle quelle — job_is_completed ne ment pas ».
    #[test]
    fn test_job_is_completed_complete_false_no_completion_time() {
        let data = serde_json::json!({
            "status": {"conditions": [{"type": "Complete", "status": "False"}], "active": 2}
        });
        assert!(!job_is_completed(&data));
    }

    #[test]
    fn test_job_is_completed_no_status() {
        let data = serde_json::json!({});
        assert!(!job_is_completed(&data));
    }

    #[test]
    fn test_job_is_completed_still_running() {
        let data = serde_json::json!({"status": {"active": 1, "succeeded": 0}});
        assert!(!job_is_completed(&data));
    }

    // ── prepare_handle ────────────────────────────────────────────────────────

    fn map(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        match v {
            serde_json::Value::Object(m) => m,
            _ => panic!("expected object"),
        }
    }

    #[test]
    fn prepare_handle_inserts_metadata_when_absent() {
        let input = map(serde_json::json!({"kind": "ConfigMap", "spec": {}}));
        let out = prepare_handle(input, None, None, None, None, false);
        assert!(out.contains_key("metadata"), "metadata must be added");
        assert!(out["metadata"].is_object());
    }

    #[test]
    fn prepare_handle_inserts_metadata_when_not_object() {
        let input = map(serde_json::json!({"metadata": "bad-string", "kind": "ConfigMap"}));
        let out = prepare_handle(input, None, None, None, None, false);
        assert!(
            out["metadata"].is_object(),
            "non-object metadata must be replaced with {{}}"
        );
    }

    #[test]
    fn prepare_handle_preserves_existing_metadata() {
        let input = map(serde_json::json!({"metadata": {"name": "foo"}, "kind": "ConfigMap"}));
        let out = prepare_handle(input, None, None, None, None, false);
        assert_eq!(out["metadata"]["name"], "foo");
    }

    #[test]
    fn prepare_handle_injects_labels_when_missing() {
        let input = map(serde_json::json!({"kind": "ConfigMap"}));
        let labels = serde_json::json!({"app": "myapp", "tier": "backend"});
        let out = prepare_handle(input, Some(labels), None, None, None, false);
        assert_eq!(out["metadata"]["labels"]["app"], "myapp");
        assert_eq!(out["metadata"]["labels"]["tier"], "backend");
    }

    #[test]
    fn prepare_handle_labels_do_not_override_existing() {
        let input = map(serde_json::json!({"metadata": {"labels": {"app": "existing"}}}));
        let labels = serde_json::json!({"app": "override-attempt", "extra": "v"});
        let out = prepare_handle(input, Some(labels), None, None, None, false);
        assert_eq!(
            out["metadata"]["labels"]["app"], "existing",
            "existing label must not be overridden"
        );
        assert_eq!(
            out["metadata"]["labels"]["extra"], "v",
            "new label must be injected"
        );
    }

    #[test]
    fn prepare_handle_owner_ref_injected_when_same_ns() {
        let input = map(serde_json::json!({"kind": "ConfigMap"}));
        let owner = serde_json::json!({"apiVersion": "v1", "kind": "Pod", "name": "owner", "uid": "abc"});
        let out = prepare_handle(
            input,
            None,
            Some(owner.clone()),
            Some("mynamespace".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        let refs = out["metadata"]["ownerReferences"].as_array().unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0]["uid"], "abc");
    }

    #[test]
    fn prepare_handle_owner_ref_not_injected_when_different_ns() {
        let input = map(serde_json::json!({"kind": "ConfigMap"}));
        let owner = serde_json::json!({"apiVersion": "v1", "kind": "Pod", "name": "owner", "uid": "abc"});
        let out = prepare_handle(
            input,
            None,
            Some(owner),
            Some("other-ns".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        assert!(
            out["metadata"]
                .as_object()
                .unwrap()
                .get("ownerReferences")
                .is_none()
        );
    }

    // Dédoublonnage par `uid` (k8s.sdd Must, décision actée) : « l'owner est APPENDU à
    // l'array ownerReferences existante SAUF si une entrée de même uid y figure déjà ».
    // Deux injections du même owner (deux écritures successives sur le même handle) ne
    // produisent qu'une entrée.
    #[test]
    fn prepare_handle_owner_ref_deduped_by_uid() {
        let owner = serde_json::json!({"apiVersion": "v1", "kind": "Pod", "name": "owner", "uid": "abc"});
        let first = prepare_handle(
            map(serde_json::json!({"kind": "ConfigMap"})),
            None,
            Some(owner.clone()),
            Some("mynamespace".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        let second = prepare_handle(
            first,
            None,
            Some(owner),
            Some("mynamespace".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        let refs = second["metadata"]["ownerReferences"].as_array().unwrap();
        assert_eq!(refs.len(), 1, "une entrée de même uid n'est pas dupliquée");
        assert_eq!(refs[0]["uid"], "abc");
    }

    #[test]
    fn prepare_handle_owner_ref_different_uid_appended() {
        let input = map(serde_json::json!({
            "kind": "ConfigMap",
            "metadata": {"ownerReferences": [{"apiVersion": "v1", "kind": "Pod", "name": "o1", "uid": "abc"}]}
        }));
        let owner = serde_json::json!({"apiVersion": "v1", "kind": "Pod", "name": "o2", "uid": "def"});
        let out = prepare_handle(
            input,
            None,
            Some(owner),
            Some("mynamespace".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        let refs = out["metadata"]["ownerReferences"].as_array().unwrap();
        assert_eq!(refs.len(), 2, "un uid différent est appendu en fin d'array");
        assert_eq!(refs[1]["uid"], "def");
    }

    // Face par défaut du Must (k8s.sdd l.145-147) : « l'owner est APPENDU à l'array
    // ownerReferences existante SAUF si une entrée de MÊME uid y figure déjà ». Un owner
    // sans clé `uid` n'a pas de uid à faire correspondre : l'exception ne peut pas porter,
    // l'entrée est appendue telle quelle (jamais jetée en silence).
    #[test]
    fn prepare_handle_owner_ref_without_uid_appended() {
        let input = map(serde_json::json!({"kind": "ConfigMap"}));
        let owner = serde_json::json!({"apiVersion": "v1", "kind": "Pod", "name": "owner-no-uid"});
        let out = prepare_handle(
            input,
            None,
            Some(owner),
            Some("mynamespace".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        let refs = out["metadata"]["ownerReferences"].as_array().unwrap();
        assert_eq!(refs.len(), 1, "un owner sans uid est appendu, pas jeté");
        assert_eq!(refs[0]["name"], "owner-no-uid");
    }

    // Le contrat ne dédoublonne QUE par uid : deux owners sans uid → deux entrées
    // (aucune correspondance de uid possible entre eux).
    #[test]
    fn prepare_handle_two_owners_without_uid_both_appended() {
        let owner_a = serde_json::json!({"apiVersion": "v1", "kind": "Pod", "name": "a"});
        let owner_b = serde_json::json!({"apiVersion": "v1", "kind": "Pod", "name": "b"});
        let first = prepare_handle(
            map(serde_json::json!({"kind": "ConfigMap"})),
            None,
            Some(owner_a),
            Some("mynamespace".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        let out = prepare_handle(
            first,
            None,
            Some(owner_b),
            Some("mynamespace".to_string()),
            Some("mynamespace".to_string()),
            true,
        );
        let refs = out["metadata"]["ownerReferences"].as_array().unwrap();
        assert_eq!(
            refs.len(),
            2,
            "sans uid, aucune déduplication possible : les deux restent"
        );
        assert_eq!(refs[0]["name"], "a");
        assert_eq!(refs[1]["name"], "b");
    }

    // Scenario « new_global = toutes les namespaces » (k8s.sdd) : `k8s_resource("pods", "")`
    // (ns vide) « se comporte comme sans ns, sans URL invalide ». Seam de la normalisation
    // appliquée par `K8sGeneric::new`/`new_api_version` AVANT la construction du handle (les
    // constructeurs eux-mêmes touchent le LazyLock CACHE — hors seam sans cluster, consigné
    // aux Tasks) ; le `ns` stocké sur le handle suit la même normalisation.
    #[test]
    fn empty_ns_is_treated_as_absent() {
        assert_eq!(normalize_ns(None), None);
        assert_eq!(normalize_ns(Some(String::new())), None);
        assert_eq!(normalize_ns(Some("app".to_string())), Some("app".to_string()));
    }

    // ── Condition closures ────────────────────────────────────────────────────

    fn dynobj(extra: serde_json::Value) -> DynamicObject {
        let mut base = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Foo",
            "metadata": {"name": "test"}
        });
        if let (Some(obj), serde_json::Value::Object(fields)) = (base.as_object_mut(), extra) {
            obj.extend(fields);
        }
        serde_json::from_value(base).unwrap()
    }

    #[test]
    fn is_condition_matches_ready_true() {
        let obj = dynobj(serde_json::json!({
            "status": {"conditions": [{"type": "Ready", "status": "True"}]}
        }));
        assert!(K8sObject::is_condition("Ready".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn is_condition_no_match_wrong_type() {
        let obj = dynobj(serde_json::json!({
            "status": {"conditions": [{"type": "Available", "status": "True"}]}
        }));
        assert!(!K8sObject::is_condition("Ready".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn is_condition_no_match_status_false() {
        let obj = dynobj(serde_json::json!({
            "status": {"conditions": [{"type": "Ready", "status": "False"}]}
        }));
        assert!(!K8sObject::is_condition("Ready".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn is_condition_missing_conditions_returns_false() {
        let obj = dynobj(serde_json::json!({"status": {}}));
        assert!(!K8sObject::is_condition("Ready".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn is_condition_missing_status_returns_false() {
        let obj = dynobj(serde_json::json!({}));
        assert!(!K8sObject::is_condition("Ready".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn is_condition_on_none_returns_false() {
        assert!(!K8sObject::is_condition("Ready".to_string()).matches_object(None));
    }

    #[test]
    fn is_status_true_boolean() {
        let obj = dynobj(serde_json::json!({"status": {"healthy": true}}));
        assert!(K8sObject::is_status("healthy".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn is_status_false_boolean() {
        let obj = dynobj(serde_json::json!({"status": {"healthy": false}}));
        assert!(!K8sObject::is_status("healthy".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn is_status_missing_prop() {
        let obj = dynobj(serde_json::json!({"status": {}}));
        assert!(!K8sObject::is_status("healthy".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn have_status_non_null() {
        let obj = dynobj(serde_json::json!({"status": {"phase": "Running"}}));
        assert!(K8sObject::have_status("phase".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn have_status_null_value() {
        let obj = dynobj(serde_json::json!({"status": {"phase": null}}));
        assert!(!K8sObject::have_status("phase".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn have_status_missing_prop() {
        let obj = dynobj(serde_json::json!({"status": {}}));
        assert!(!K8sObject::have_status("phase".to_string()).matches_object(Some(&obj)));
    }

    #[test]
    fn have_status_value_matches() {
        let obj = dynobj(serde_json::json!({"status": {"phase": "Running"}}));
        assert!(
            K8sObject::have_status_value("phase".to_string(), "Running".to_string())
                .matches_object(Some(&obj))
        );
    }

    #[test]
    fn have_status_value_no_match() {
        let obj = dynobj(serde_json::json!({"status": {"phase": "Pending"}}));
        assert!(
            !K8sObject::have_status_value("phase".to_string(), "Running".to_string())
                .matches_object(Some(&obj))
        );
    }

    // ── Scenario « ponts async → sync sans panique » (k8s.sdd, Raises) ──
    // Seam minimal : `tower_test::mock` (dev-dep déjà employée par ./oci.rs) sert de faux
    // API server à `kube::Client::new`, et le handle `K8sGeneric` est construit à la main
    // (champs PUBLICS) SANS toucher les LazyLock CLIENT/CACHE (aucun cluster). Face choisie :
    // `K8sGeneric::get`, typée `crate::Result` — l'erreur du pont y est verrouillable typée.
    use kube::client::Body;

    fn mocked_generic() -> (
        K8sGeneric,
        tower_test::mock::Handle<http::Request<Body>, http::Response<Body>>,
    ) {
        let (mock_service, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
        let ar = ApiResource {
            group: String::new(),
            version: "v1".to_string(),
            api_version: "v1".to_string(),
            kind: "ConfigMap".to_string(),
            plural: "configmaps".to_string(),
        };
        let api: Api<DynamicObject> = Api::all_with(kube::Client::new(mock_service, "ns"), &ar);
        (
            K8sGeneric {
                api: Some(api),
                ns: Some("ns".to_string()),
                scope: Scope::Namespaced,
                kind: "ConfigMap".to_string(),
                ctx: Context::Global,
            },
            handle,
        )
    }

    fn json_ok_response() -> http::Response<Body> {
        http::Response::builder()
            .status(200)
            .header("Content-Type", "application/json")
            .body(Body::from(
                br#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}"#.to_vec(),
            ))
            .unwrap()
    }

    // Voix « hors runtime » : le runtime temporaire de `crate::rt::block_on` sert la requête
    // (répondue par le mock resté vivant sur un runtime multi-thread dédié), sans panique.
    // Avant la migration, `Handle::current()` panique ici.
    #[test]
    fn get_outside_runtime_is_served_by_the_temporary_runtime() {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        // `kube::Client::new` emballe le service dans un `tower::Buffer` dont le worker se
        // spawn À LA CONSTRUCTION : le handle est donc bâti sur le runtime dédié, puis
        // `get` est appelé depuis le fil principal SANS runtime (voie runtime temporaire).
        let (generic, handle) = server_rt.block_on(async { mocked_generic() });
        let responder = server_rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let (_req, send) = handle.next_request().await.expect("service not called");
            send.send_response(json_ok_response());
        });
        let obj = generic
            .get("x")
            .expect("hors runtime, la voie runtime temporaire doit servir sans panique");
        assert_eq!(obj.types.expect("TypeMeta servi").kind, "ConfigMap");
        server_rt.block_on(responder).unwrap();
    }

    // Voix `current_thread` : le pont rend l'@variant-Error::Other explicite de rt.sdd (typée,
    // face `crate::Result`) et AUCUNE requête n'atteint le faux API server.
    #[tokio::test(flavor = "current_thread")]
    async fn get_on_current_thread_returns_error_without_reaching_the_api() {
        let (generic, mut handle) = mocked_generic();
        match generic.get("x") {
            Err(crate::Error::Other(msg)) => assert!(
                msg.contains("requires a multi-thread tokio runtime"),
                "message attendu explicite, obtenu : {msg}"
            ),
            other => panic!("Error::Other attendu, rendu : {other:?}"),
        }
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), handle.next_request())
                .await
                .is_err(),
            "le futur interne ne doit pas être exécuté : aucune requête attendue"
        );
    }

    // ── Scenario « pont du résolveur : Err typé, plus de panique » (k8s.sdd `Raises`,
    // décision du développeur principal 2026-10-10) ──
    // Seam verrouillable SANS cluster : sous `current_thread`, `rt::block_on` refuse AVANT
    // de polliner le futur — le LazyLock CACHE (et sa panic d'initialisation) ne sont
    // jamais touchés. Les cinq faces jouent par `k8s_resource` surchargé par arité :
    // `new_global` (1 chaîne), `new_ns` (2), `new_group_ns` (3, avec et sans `/` — le cas
    // avec `/` route vers `new_api_version`). Les faces Rust directes `new`/
    // `new_api_version` ne sont verrouillables qu'avec la signature `Result` (leur test
    // voyage avec la conversion). `catch_unwind` rend le test rouge sous l'ancien code :
    // la panique `expect` y est capturée et tombe sous le `panic!` du troisième bras.
    #[tokio::test(flavor = "current_thread")]
    async fn k8s_resource_constructors_render_bridge_error_not_panic_on_current_thread() {
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        for script in [
            r#"k8s_resource("pods")"#,
            r#"k8s_resource("pods", "app")"#,
            r#"k8s_resource("v1", "mod", "app")"#,
            r#"k8s_resource("acme.io/v1", "widget", "app")"#,
        ] {
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.eval::<Dynamic>(script)));
            match outcome {
                Ok(Err(e)) => assert!(
                    e.to_string().contains("requires a multi-thread tokio runtime"),
                    "l'exception script doit porter l'erreur du pont ({script}) : {e}"
                ),
                Ok(Ok(v)) => panic!("une erreur était attendue, rendu : {v:?} ({script})"),
                Err(payload) => panic!(
                    "panique capturée sur {script} : le pont doit rendre Err, jamais paniquer ({payload:?})"
                ),
            }
        }
    }

    // Face Rust directe, verrouillable SANS cluster sous `current_thread` (le futur n'est
    // jamais polliné, le LazyLock CACHE n'est pas touché). Hors runtime, la résolution
    // d'abord le CACHE — voie `populate_cache` (panic d'infrastructure contractée,
    // k8s.sdd) — donc non verrouillable sans cluster : consigné aux Tasks de k8s.sdd.
    #[tokio::test(flavor = "current_thread")]
    async fn new_on_current_thread_returns_typed_bridge_error() {
        match K8sGeneric::new("pods", Some("app".to_string())) {
            Err(crate::Error::Other(msg)) => assert!(
                msg.contains("requires a multi-thread tokio runtime"),
                "message attendu explicite, obtenu : {msg}"
            ),
            other => panic!("Error::Other attendu, rendu : {other:?}"),
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn new_api_version_on_current_thread_returns_typed_bridge_error() {
        match K8sGeneric::new_api_version("acme.io", "v1", "widget", None) {
            Err(crate::Error::Other(msg)) => assert!(
                msg.contains("requires a multi-thread tokio runtime"),
                "message attendu explicite, obtenu : {msg}"
            ),
            other => panic!("Error::Other attendu, rendu : {other:?}"),
        }
    }

    #[test]
    fn have_status_value_missing_prop() {
        let obj = dynobj(serde_json::json!({"status": {}}));
        assert!(
            !K8sObject::have_status_value("phase".to_string(), "Running".to_string())
                .matches_object(Some(&obj))
        );
    }

    // ── Seam `rhai_*` de K8sRaw ───────────────────────────────────────────────
    // Face verrou : le corps JSON du serveur rendu en Dynamic par l'appel (k8s.sdd Must,
    // décision actée : « les wrappers rhai_* convertissent en Dynamic directement
    // (to_dynamic), sans le double round-trip identité actuel »). Ces verrous sont écrits
    // AVANT le nettoyage et verrouillent le comportement attendu identique après (la
    // conversion directe n'est pas observable de l'extérieur — signalée au rapport comme
    // characterization, aucun test échouant n'existe pour un nettoyage à comportement
    // inchangé).
    fn mocked_raw() -> (
        K8sRaw,
        tower_test::mock::Handle<http::Request<Body>, http::Response<Body>>,
    ) {
        let (mock_service, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
        (
            K8sRaw {
                client: kube::Client::new(mock_service, "ns"),
            },
            handle,
        )
    }

    // Le handle est bâti sur un runtime dédié (le `tower::Buffer` de `Client::new` se spawn
    // à la construction), l'appel `rhai_*` part du fil principal SANS runtime (voie secours
    // `rt::block_on`, runtime temporaire) — même patron que `mocked_generic` ci-dessus.
    fn raw_dynamic_served(
        body: &'static str,
        call: impl FnOnce(&mut K8sRaw) -> RhaiRes<Dynamic>,
    ) -> serde_json::Value {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut raw, handle) = server_rt.block_on(async { mocked_raw() });
        let responder = server_rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let (_req, send) = handle.next_request().await.expect("service not called");
            send.send_response(
                http::Response::builder()
                    .status(200)
                    .header("Content-Type", "application/json")
                    .body(Body::from(body.as_bytes().to_vec()))
                    .unwrap(),
            );
        });
        let out = call(&mut raw).expect("le corps JSON doit être servi en Dynamic");
        server_rt.block_on(responder).unwrap();
        serde_json::to_value(&out).expect("le Dynamic rendu est sérialisable")
    }

    #[test]
    fn rhai_get_url_returns_json_body_as_dynamic() {
        let rendered = raw_dynamic_served(
            r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"data":{"k":"v"},"count":42}"#,
            |raw| raw.rhai_get_url("/api/v1/namespaces/ns/configmaps".to_string()),
        );
        assert_eq!(rendered["kind"], "ConfigMap");
        assert_eq!(rendered["data"]["k"], "v");
        assert_eq!(rendered["count"], 42, "l'entier traverse la conversion");
    }

    #[test]
    fn rhai_get_api_version_returns_version_body() {
        let rendered = raw_dynamic_served(
            r#"{"major":"1","minor":"31","gitVersion":"v1.31.0"}"#,
            K8sRaw::rhai_get_api_version,
        );
        assert_eq!(rendered["gitVersion"], "v1.31.0");
    }

    #[test]
    fn rhai_get_api_resources_returns_discovery_body() {
        let rendered = raw_dynamic_served(
            r#"{"kind":"APIGroupDiscoveryList","apiVersion":"apidiscovery.k8s.io/v2","items":[]}"#,
            K8sRaw::rhai_get_api_resources,
        );
        assert_eq!(rendered["kind"], "APIGroupDiscoveryList");
        assert!(rendered["items"].is_array());
    }

    // ── Seam `tower-test` des waits (helper unique, k8s.sdd `Must` l.183-199, décision
    // actée) ────────────────────────────────────────────────────────────────────
    // Scenarios verrouillés : « waits — erreur transitoire réessayée, objet supprimé
    // fail-fast », « wait_for — l'exception du predicate n'est pas fatale », « waits —
    // secondes clamp, Elapsed, KubeWaitError, uid seul message local ».
    //
    // Faux API server `tower-test` (même patron que `mocked_generic` : handle et
    // `tower::Buffer` du client bâtis sur un runtime dédié, l'appel part du fil principal
    // SANS runtime — voie secours `rt::block_on`). Une tentative de watch = un LIST (le
    // `watch_object` de kube 3.1 démarre par une liste filtrée sur le nom) puis un WATCH ;
    // le corps du watch est du JSON à un événement par ligne (mesuré : `LinesCodec` de
    // `Client::request_events`), et la fin du corps est un EOF que le watcher re-watche EN
    // SILENCE (mesuré : `None => State::InitListed` dans `watcher.rs`).
    // Les timeouts de test sont en i64 secondes (granularité du contrat, `Accepts`) : 1 s
    // en pratique, backoff initial 100 ms.

    fn mocked_object() -> (
        K8sObject,
        tower_test::mock::Handle<http::Request<Body>, http::Response<Body>>,
    ) {
        let (mock_service, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
        let ar = ApiResource {
            group: String::new(),
            version: "v1".to_string(),
            api_version: "v1".to_string(),
            kind: "ConfigMap".to_string(),
            plural: "configmaps".to_string(),
        };
        let api: Api<DynamicObject> = Api::namespaced_with(kube::Client::new(mock_service, "ns"), "ns", &ar);
        let obj: PartialObjectMeta = serde_json::from_value(serde_json::json!({
            "metadata": { "name": "x", "uid": "uid-1", "resourceVersion": "1" }
        }))
        .unwrap();
        (
            K8sObject {
                api,
                obj,
                kind: "ConfigMap".to_string(),
            },
            handle,
        )
    }

    fn http_json(status: u16, body: &str) -> http::Response<Body> {
        http::Response::builder()
            .status(status)
            .header("Content-Type", "application/json")
            .body(Body::from(body.as_bytes().to_vec()))
            .unwrap()
    }

    /// Sert les responses dans l'ordre aux requêtes entrantes ; quand la liste est épuisée,
    /// la prochaine requête reste sans réponse (watch pendant — le timeout global tranche).
    fn served_wait(
        responses: Vec<(u16, String)>,
        call: impl FnOnce(&mut K8sObject) -> RhaiRes<()>,
    ) -> RhaiRes<()> {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut obj, handle) = server_rt.block_on(async { mocked_object() });
        let responder = server_rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let mut responses = std::collections::VecDeque::from(responses);
            loop {
                let Some((_req, send)) = handle.next_request().await else {
                    return;
                };
                let Some((status, body)) = responses.pop_front() else {
                    // responses épuisées : la requête suivante reste à jamais sans réponse
                    // (watch pendant — le timeout global du wait tranche).
                    loop {
                        std::future::pending::<()>().await;
                    }
                };
                send.send_response(http_json(status, &body));
            }
        });
        let out = call(&mut obj);
        responder.abort();
        out
    }

    // Scénario : l'objet vu par le LIST initial, puis DELETED pendant le watch.
    const OBJ_NOT_READY: &str = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"11"}}"#;
    const OBJ_READY: &str = r#"{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"11"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}"#;

    fn list_of(item: &'static str) -> String {
        format!(
            r#"{{"apiVersion":"v1","kind":"ConfigMapList","metadata":{{"resourceVersion":"10"}},"items":[{item}]}}"#
        )
    }
    fn list_empty() -> String {
        r#"{"apiVersion":"v1","kind":"ConfigMapList","metadata":{"resourceVersion":"10"},"items":[]}"#
            .to_string()
    }
    fn watch_events(events: &[&'static str]) -> String {
        format!("{}\n", events.join("\n"))
    }
    fn status_body(code: u16, reason: &str) -> String {
        format!(
            r#"{{"kind":"Status","apiVersion":"v1","metadata":{{}},"status":"Failure","message":"{reason}","reason":"{reason}","code":{code}}}"#
        )
    }

    // ── Verdicts de classement (k8s.sdd `Must` : « classe les erreurs ») ──────
    // Le classement est verrouillé ici sur les types mesurés de kube-runtime 3.1 :
    // `wait::Error::ProbeFailed(watcher::Error)`, dont les variantes portent soit un
    // `kube::Error` (list/watch transportés), soit un `Status` (`WatchEvent::Error` —
    // c'est par là que tombe le `410 Gone`).

    fn probe(w: kube::runtime::watcher::Error) -> kube::runtime::wait::Error {
        kube::runtime::wait::Error::ProbeFailed(w)
    }
    fn api_status(code: u16) -> kube::Error {
        kube::Error::Api(Box::new(kube::core::Status {
            code,
            ..std::default::Default::default()
        }))
    }

    #[test]
    fn watch_verdicts_transient_and_definitive_classes() {
        use kube::runtime::watcher::Error as WatcherError;
        // Transitoires (k8s.sdd : 429, 5xx, timeout, coupure, 410) :
        for code in [408_u16, 410, 429, 500, 502, 503, 599] {
            assert_eq!(
                classify_wait_error(&probe(WatcherError::InitialListFailed(api_status(code)))),
                WatchFailure::Transient,
                "HTTP {code} doit être transitoire"
            );
        }
        assert_eq!(
            classify_wait_error(&probe(WatcherError::WatchStartFailed(api_status(503)))),
            WatchFailure::Transient,
            "5xx au démarrage du watch : transitoire"
        );
        assert_eq!(
            classify_wait_error(&probe(WatcherError::WatchFailed(kube::Error::ReadEvents(
                std::io::Error::other("pipe fermé"),
            )))),
            WatchFailure::Transient,
            "coupure du flux d'événements : transitoire"
        );
        assert_eq!(
            classify_wait_error(&probe(WatcherError::WatchFailed(kube::Error::Service(
                "connection reset".into(),
            )))),
            WatchFailure::Transient,
            "erreur de service (transport) : transitoire"
        );
        assert_eq!(
            classify_wait_error(&probe(WatcherError::WatchError(Box::new(kube::core::Status {
                code: 410,
                ..std::default::Default::default()
            },)))),
            WatchFailure::Transient,
            "410 Gone reçu comme événement ERROR : transitoire (reprise de la resourceVersion par re-liste)"
        );
        // Définitives (k8s.sdd : 401, 403, 404, requête invalide) :
        for code in [400_u16, 401, 403, 404, 409] {
            assert_eq!(
                classify_wait_error(&probe(WatcherError::InitialListFailed(api_status(code)))),
                WatchFailure::Definitive,
                "HTTP {code} doit être définitive"
            );
        }
        assert_eq!(
            classify_wait_error(&probe(WatcherError::WatchFailed(kube::Error::SerdeError(
                serde_json::from_str::<serde_json::Value>("{ pas du json").unwrap_err(),
            )))),
            WatchFailure::Definitive,
            "réponse non désérialisable : famille requête invalide"
        );
        assert_eq!(
            classify_wait_error(&probe(WatcherError::NoResourceVersion)),
            WatchFailure::Definitive,
            "resourceVersion absente : la resource ne supporte pas le watch, réessayer ne peut rien"
        );
    }

    // ── Scénario « erreur transitoire réessayée » ─────────────────────────────

    // Given un client tower-test dont le watch répond d'abord 429 puis un event
    // satisfaisant la condition ; When wait_condition("Ready", 30) ; Then la wait réussit
    // après un réessai avec backoff, sans erreur. (Ici le 429 tombe sur le LIST de la
    // 1ʳᵉ tentative ; timeout 1 s au lieu de 30 pour la vitesse du test.)
    #[test]
    fn wait_condition_retries_429_then_succeeds() {
        let out = served_wait(
            vec![
                (429, status_body(429, "TooManyRequests")),
                (200, list_of(OBJ_READY)),
            ],
            |obj| obj.wait_condition("Ready".to_string(), 1),
        );
        assert!(
            out.is_ok(),
            "le 429 est transitoire, la wait doit aboutir : {out:?}"
        );
    }

    // 410 Gone reçu comme ERROR event en cours de watch : transitoire, et la reprise
    // (nouvelle liste, resourceVersion renouvelée par la lib) mène au succès.
    #[test]
    fn wait_condition_retries_410_gone_then_succeeds() {
        let gone = watch_events(&[
            r#"{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old","reason":"Gone","code":410}}"#,
        ]);
        let out = served_wait(
            vec![
                (200, list_of(OBJ_NOT_READY)),
                (200, gone),
                (200, list_of(OBJ_READY)),
            ],
            |obj| obj.wait_condition("Ready".to_string(), 1),
        );
        assert!(
            out.is_ok(),
            "le 410 est transitoire, la wait doit aboutir : {out:?}"
        );
    }

    // Given un watch qui répond des 5xx jusqu'à l'écoulement du timeout ; Then l'échec
    // est Error::Elapsed (« Elapsed wait error: … » rendu par rhai_err).
    #[test]
    fn wait_condition_5xx_until_timeout_is_elapsed() {
        let out = served_wait(vec![(503, status_body(503, "ServiceUnavailable")); 30], |obj| {
            obj.wait_condition("Ready".to_string(), 1)
        });
        let err = out.expect_err("les 5xx jusqu'au timeout doivent échouer");
        assert!(
            err.to_string().contains("Elapsed wait error"),
            "le timeout global est Elapsed, obtenu : {err}"
        );
    }

    // Given un watch coupé par une erreur de connexion, puis rétabli avant le timeout ;
    // Then la wait réussit de même. (Mesuré : une fin de corps de watch est un EOF que
    // le watcher re-watche en SILENCE — `(None, State::InitListed)` — sans article
    // d'erreur ; le réessai visible est la 2ᵉ requête de watch.)
    #[test]
    fn watch_eof_reconnect_then_satisfying_event_succeeds() {
        let not_ready = watch_events(&[
            r#"{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"11"}}}"#,
        ]);
        let ready = watch_events(&[
            r#"{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"12"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}}"#,
        ]);
        let out = served_wait(
            vec![(200, list_of(OBJ_NOT_READY)), (200, not_ready), (200, ready)],
            |obj| obj.wait_condition("Ready".to_string(), 1),
        );
        assert!(
            out.is_ok(),
            "coupure puis rétablissement avant le timeout : succès sans erreur : {out:?}"
        );
    }

    // ── Scénario « erreur définitive : échec immédiat, sans second watch » ────

    // Given un watch qui répond 403 à wait_condition ; Then l'échec est immédiat en
    // Error::KubeWaitError via rhai_err, sans attendre le timeout ni resservir une requête.
    #[test]
    fn wait_condition_403_fails_immediately_without_second_request() {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut obj, handle) = server_rt.block_on(async { mocked_object() });
        let responder = server_rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let Some((_req, send)) = handle.next_request().await else {
                return false;
            };
            send.send_response(http_json(403, &status_body(403, "Forbidden")));
            // Verrou du compte de requêtes : aucune 2ᵉ requête dans la foulée.
            tokio::time::timeout(std::time::Duration::from_millis(200), handle.next_request())
                .await
                .is_err()
        });
        let out = obj.wait_condition("Ready".to_string(), 1);
        let quiet = server_rt.block_on(responder).unwrap();
        let err = out.expect_err("le 403 est définitif");
        assert!(
            err.to_string().contains("K8s wait error"),
            "définitive → KubeWaitError, obtenu : {err}"
        );
        assert!(quiet, "aucun second watch après une erreur définitive");
    }

    // ── Scénario « objet supprimé pendant l'attente » ─────────────────────────

    #[test]
    fn deleted_mid_wait_fails_fast_with_exact_string() {
        let deleted = watch_events(&[
            r#"{"type":"DELETED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"12"}}}"#,
        ]);
        let out = served_wait(vec![(200, list_of(OBJ_NOT_READY)), (200, deleted)], |obj| {
            obj.wait_condition("Ready".to_string(), 1)
        });
        let err = out.expect_err("Deleted pendant la wait doit échouer");
        assert!(
            err.to_string().contains("object x was deleted while waiting"),
            "la chaîne exacte doit être rendue, obtenu : {err}"
        );
    }

    #[test]
    fn deleted_counts_as_success_for_wait_deleted() {
        let deleted = watch_events(&[
            r#"{"type":"DELETED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"12"}}}"#,
        ]);
        let out = served_wait(vec![(200, list_of(OBJ_NOT_READY)), (200, deleted)], |obj| {
            obj.rhai_wait_deleted(1)
        });
        assert!(out.is_ok(), "pour wait_deleted, Deleted est le succès : {out:?}");
    }

    // ── Scénario « wait_for — l'exception du predicate n'est pas fatale » ─────
    // Full Rhai : le VRAI K8sObject, enregistré sur un engine nu (wait_for est câblé par
    // la macro `register_k8s_object` ; pas de LazyLock touché).

    fn wait_for_script(obj: &K8sObject, script: &str) -> RhaiRes<()> {
        let mut engine = Engine::new();
        engine
            .register_type_with_name::<K8sObject>("K8sObject")
            .register_fn("wait_for", K8sObject::wait_for);
        let mut scope = rhai::Scope::new();
        scope.push("o", Dynamic::from(obj.clone()));
        engine.eval_with_scope::<Dynamic>(&mut scope, script).map(|_| ())
    }

    // Given un predicate qui lève au 1er event puis retourne vrai au 2ᵉ ; Then la wait
    // RÉUSSIT : l'exception du 1ᵉʳ event est oubliée.
    #[test]
    fn wait_for_predicate_raise_then_satisfy_succeeds() {
        let events = watch_events(&[
            r#"{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"11"},"spec":{"n":1}}}"#,
            r#"{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"12"},"spec":{"n":2}}}"#,
        ]);
        let out = served_wait(vec![(200, list_empty()), (200, events)], |obj| {
            wait_for_script(
                obj,
                r#"o.wait_for(|x| { if x.spec.n == 1 { throw "boom1" } x.spec.n == 2 }, 1)"#,
            )
        });
        assert!(
            out.is_ok(),
            "un event satisfaisant après une exception doit réussir (exception oubliée) : {out:?}"
        );
    }

    // Given un predicate qui lève à chaque event jusqu'au timeout ; Then c'est la
    // DERNIÈRE exception qui est rendue (deux messages distincts, la dernière gagne),
    // et non un Elapsed trompeur.
    #[test]
    fn wait_for_predicate_last_exception_wins_at_timeout() {
        let events = watch_events(&[
            r#"{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"11"},"spec":{"n":1}}}"#,
            r#"{"type":"MODIFIED","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","uid":"uid-1","resourceVersion":"12"},"spec":{"n":2}}}"#,
        ]);
        let out = served_wait(vec![(200, list_empty()), (200, events)], |obj| {
            wait_for_script(
                obj,
                r#"o.wait_for(|x| { if x.spec.n == 1 { throw "boom1" } throw "boom2" }, 1)"#,
            )
        });
        let err = out.expect_err("le predicate lève jusqu'au timeout");
        let msg = err.to_string();
        assert!(
            msg.contains("boom2"),
            "la DERNIÈRE exception doit être rendue, obtenu : {msg}"
        );
        assert!(
            !msg.contains("boom1"),
            "la première exception doit avoir été effacée, obtenu : {msg}"
        );
        assert!(
            !msg.contains("Elapsed wait error"),
            "pas d'Elapsed trompeur quand une exception existe, obtenu : {msg}"
        );
    }

    // ── Quanta et chaînes locales (scénario « waits — secondes clamp… ») ──────

    // Le `-5` seul devient timeout `0 s` immédiat Elapsed (jamais une erreur d'argument).
    #[test]
    fn negative_timeout_is_immediate_elapsed() {
        let out = served_wait(vec![], |obj| obj.wait_condition("Ready".to_string(), -5));
        let err = out.expect_err("timeout négatif = 0 s = Elapsed immédiat");
        assert!(
            err.to_string().contains("Elapsed wait error"),
            "clamp à 0 s puis Elapsed, obtenu : {err}"
        );
    }

    // L'unique chaîne locale du vrai (Rhai) : wait_deleted sans uid échoue AVANT le
    // timeout, quel que soit le timeout.
    #[test]
    fn wait_deleted_without_uid_is_local_string_before_any_timeout() {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut obj = server_rt.block_on(async {
            let (mock_service, _handle) =
                tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let ar = ApiResource {
                group: String::new(),
                version: "v1".to_string(),
                api_version: "v1".to_string(),
                kind: "ConfigMap".to_string(),
                plural: "configmaps".to_string(),
            };
            K8sObject {
                api: Api::namespaced_with(kube::Client::new(mock_service, "ns"), "ns", &ar),
                obj: serde_json::from_value(serde_json::json!({ "metadata": { "name": "gone" } })).unwrap(),
                kind: "ConfigMap".to_string(),
            }
        });
        let err = obj
            .rhai_wait_deleted(-5)
            .expect_err("uid absent → erreur locale, pas de timeout");
        assert!(
            err.to_string()
                .contains("cannot wait for deletion of gone: uid is missing"),
            "la chaîne locale doit être rendue, obtenu : {err}"
        );
    }

    // ── Migration workload : la face typée passe par le même helper ───────────
    #[test]
    fn workload_wait_available_satisfied_on_initial_list() {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut dep, handle) = server_rt.block_on(async {
            let (mock_service, handle) =
                tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let api: Api<Deployment> = Api::namespaced(kube::Client::new(mock_service, "ns"), "ns");
            let obj: Deployment = serde_json::from_value(serde_json::json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": { "name": "d", "resourceVersion": "1" },
                "status": { "conditions": [{ "type": "Available", "status": "True" }] }
            }))
            .unwrap();
            (K8sDeploy { api, obj }, handle)
        });
        let list = r#"{"apiVersion":"apps/v1","kind":"DeploymentList","metadata":{"resourceVersion":"2"},"items":[{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"d","resourceVersion":"1"},"status":{"conditions":[{"type":"Available","status":"True"}]}}]}"#;
        let responder = server_rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let Some((_req, send)) = handle.next_request().await else {
                return;
            };
            send.send_response(http_json(200, list));
            std::future::pending::<()>().await;
        });
        let out = dep.wait_available(1);
        responder.abort();
        assert!(out.is_ok(), "condition satisfaie dès la liste initiale : {out:?}");
    }

    // ══ Conversion des Scenario sans test (k8s.sdd Tasks, lot 2026-10-11) ═══════
    // Deux seams, aucun cluster :
    // - in-process : handles `K8sGeneric`/`K8sRaw`/workloads construits À LA MAIN sur
    //   `tower_test::mock` (mêmes champs publics que `mocked_generic`) — les LazyLock
    //   CLIENT/RAW_CLIENT/CACHE ne sont jamais touchés par ces tests ;
    // - fils auto-ré-exécutés (patron ./oci.rs, marqueur + `current_exe` + `--exact`) :
    //   tout ce qui requiert un état global frais (providers non posés, `CLIENT_NAME`
    //   jamais posé) ou hydrate un LazyLock (CLIENT/RAW_CLIENT sur mock, CACHE peuplé
    //   par une discovery servie par mock).

    const CHILD_ASSERTED: &str = "VYVIL_K8S_CHILD_ASSERTED";

    /// Ligne de requête capturée par le faux API server : `METHODE chemin?query`,
    /// suffixée du `Content-Type` et du corps (utile aux verrous SSA/injection).
    type Seen = Arc<std::sync::Mutex<Vec<String>>>;

    /// Faux API server servant `responses` dans l'ordre (puis pendant), handle
    /// `K8sGeneric` cœur v1/pods (namespacé `app` si `ns`, sinon toutes namespaces),
    /// construit sur un runtime dédié — le handle de mock (`tower::Buffer`) se spawn À
    /// la construction. L'appel part du fil de test SANS runtime (voie secours
    /// `rt::block_on`, patron `get_outside_runtime…`).
    fn generic_over_mock(
        ns: Option<&str>,
        responses: Vec<(u16, String)>,
    ) -> (
        K8sGeneric,
        Seen,
        tokio::runtime::Runtime,
        tokio::task::JoinHandle<()>,
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let seen: Seen = Arc::default();
        let (mock_service, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
        let ar = ApiResource {
            group: String::new(),
            version: "v1".to_string(),
            api_version: "v1".to_string(),
            kind: "Pod".to_string(),
            plural: "pods".to_string(),
        };
        let client = rt.block_on(async { kube::Client::new(mock_service, "ns") });
        let api: Api<DynamicObject> = match ns {
            Some(ns) => Api::namespaced_with(client, ns, &ar),
            None => Api::all_with(client, &ar),
        };
        let generic = K8sGeneric {
            api: Some(api),
            ns: ns.map(str::to_string),
            scope: if ns.is_none() {
                Scope::Cluster
            } else {
                Scope::Namespaced
            },
            kind: "Pod".to_string(),
            ctx: Context::Global,
        };
        let seen2 = Arc::clone(&seen);
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let mut responses = std::collections::VecDeque::from(responses);
            loop {
                let Some((req, send)) = handle.next_request().await else {
                    return;
                };
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let query = req.uri().query().map_or_else(String::new, |q| format!("?{q}"));
                let ctype = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = req.into_body().collect_bytes().await.unwrap_or_default();
                let body_text = String::from_utf8_lossy(&body).into_owned();
                seen2.lock().unwrap().extend(std::iter::once(format!(
                    "{method} {path}{query}|{ctype}|{body_text}"
                )));
                let Some((status, body)) = responses.pop_front() else {
                    loop {
                        std::future::pending::<()>().await;
                    }
                };
                send.send_response(http_json(status, &body));
            }
        });
        (generic, seen, rt, responder)
    }

    fn seen_lines(seen: &Seen) -> Vec<String> {
        seen.lock().unwrap().clone()
    }

    fn pod_body(name: &str) -> String {
        format!(r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"{name}","namespace":"app"}}}}"#)
    }

    fn pod_list(items: &[&str]) -> String {
        let items: Vec<String> = items.iter().map(|n| pod_body(n)).collect();
        format!(
            r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"1"}},"items":[{}]}}"#,
            items.join(",")
        )
    }

    /// Corps d'un workload servi par GET : apiVersion/kind/metadata.name — le nom relu
    /// est le dernier segment de l'URL (`spawn_workload_child_api` sert la même forme).
    fn workload_body(api_version: &str, kind: &str, path: &str) -> String {
        let name = path.rsplit('/').next().unwrap_or("?");
        format!(r#"{{"apiVersion":"{api_version}","kind":"{kind}","metadata":{{"name":"{name}"}}}}"#)
    }

    // ── Scenario « 404 est une erreur, exist est un ouï-dire du cache » ──────
    // Les trois faces typées (`get`, `get_meta`, `delete`) rendent la chaîne
    // « K8s error: … » (préfixe seul contracté) ; la face script (`rhai_get`) la
    // porte aussi via `rhai_err`.
    #[test]
    fn get_get_meta_delete_404_render_the_kube_error_prefix() {
        for call in 0..4 {
            let (generic, _seen, rt, responder) =
                generic_over_mock(Some("app"), vec![(404, status_body(404, "Not Found"))]);
            let outcome = match call {
                0 => generic.get("absent").map(|_| ()).map_err(|e| e.to_string()),
                1 => generic.get_meta("absent").map(|_| ()).map_err(|e| e.to_string()),
                2 => generic.delete("absent").map_err(|e| e.to_string()),
                _ => {
                    let mut g = generic;
                    g.rhai_get("absent".to_string())
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                }
            };
            responder.abort();
            drop(rt);
            let err = outcome.expect_err("le 404 doit rendre une erreur");
            if call < 3 {
                assert!(
                    err.starts_with("K8s error: "),
                    "préfixe « K8s error: » attendu (face typée), obtenu : {err}"
                );
            } else {
                assert!(
                    err.contains("K8s error"),
                    "le préfixe traverse la conversion Rhai (face script), obtenu : {err}"
                );
            }
        }
    }

    // Scénario (l. 590) : `exist` regarde la RÉSOLUTION du handle, jamais le contenu
    // du cluster — AUCUNE requête n'est émise (le mock sans réponse n'est jamais
    // sollicité : `next_request` reste vide).
    #[tokio::test(flavor = "current_thread")]
    async fn exist_is_resolution_hearsay_and_never_calls_the_api() {
        let (generic, mut handle) = mocked_generic();
        assert!(
            generic.exist(),
            "handle résolu : exist vrai sans regarder d'objet"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), handle.next_request())
                .await
                .is_err(),
            "exist ne doit émettre AUCUNE requête API"
        );
    }

    // Handle non résolu (api: None) : `exist` rend faux SANS erreur (jamais
    // `UnsupportedMethod`), l'usage des autres méthodes rend « Unsupported method ».
    #[test]
    fn unresolved_handle_renders_unsupported_method_at_use_not_construction() {
        let unresolved = K8sGeneric {
            api: None,
            ns: None,
            scope: Scope::Cluster,
            kind: String::new(),
            ctx: Context::Global,
        };
        assert!(!unresolved.exist());
        let mut g = unresolved;
        assert!(
            !g.rhai_exist()
                .expect("exist ne doit jamais lever")
                .as_bool()
                .unwrap(),
            "exist non résolu : faux, jamais UnsupportedMethod"
        );
        let errs: Vec<String> = vec![
            g.get("x").map(|_| ()).unwrap_err().to_string(),
            g.list().map(|_| ()).unwrap_err().to_string(),
            g.get_meta("x").map(|_| ()).unwrap_err().to_string(),
            g.list_meta().map(|_| ()).unwrap_err().to_string(),
            g.delete("x").unwrap_err().to_string(),
            g.create(serde_json::Map::new())
                .map(|_| ())
                .unwrap_err()
                .to_string(),
            g.replace("x", serde_json::Map::new())
                .map(|_| ())
                .unwrap_err()
                .to_string(),
            g.patch("x", serde_json::Map::new())
                .map(|_| ())
                .unwrap_err()
                .to_string(),
            g.apply("x", serde_json::Map::new())
                .map(|_| ())
                .unwrap_err()
                .to_string(),
        ];
        for e in errs {
            assert!(
                e.contains("Unsupported method"),
                "« Unsupported method » attendu, obtenu : {e}"
            );
        }
    }

    // ── Scenario « new_global = toutes les namespaces » (face typée) ──────────
    // Handle sans ns : `Api::all` → URL sans segment `namespaces`, couverture de
    // toutes les namespaces ; le sélecteur de labels passe VERBATIM dans la query.
    #[test]
    fn list_on_all_namespaces_handle_omits_the_namespaces_segment() {
        let (generic, seen, rt, responder) = generic_over_mock(None, vec![(200, pod_list(&["a", "b"]))]);
        let out = generic.list().expect("la liste doit être servie");
        responder.abort();
        drop(rt);
        assert_eq!(out.items.len(), 2, "les deux objets traversent");
        let lines = seen_lines(&seen);
        assert_eq!(lines.len(), 1);
        assert!(
            lines[0].starts_with("GET /api/v1/pods") && !lines[0].contains("/namespaces/"),
            "toutes namespaces = URL sans « /namespaces/ », obtenu : {}",
            lines[0]
        );
    }

    #[test]
    fn list_labels_passes_the_selector_verbatim_in_the_query() {
        let (generic, seen, rt, responder) = generic_over_mock(Some("app"), vec![(200, pod_list(&[]))]);
        generic
            .list_labels("app=web".to_string())
            .expect("la liste filtrée doit être servie");
        responder.abort();
        drop(rt);
        let lines = seen_lines(&seen);
        let query = lines[0].split('|').next().expect("segment méthode+URL");
        assert!(
            query.starts_with("GET /api/v1/namespaces/app/pods?")
                && query.contains("labelSelector=app")
                && query.contains("web"),
            "le sélecteur passe verbatim dans la query, obtenu : {query}"
        );
    }

    // ── Scenario « labels et ownerReferences injectés à chaque écriture » ─────
    // Providers posés GLOBALEMENT (valeurs fixes, seule la face wire les lit en
    // in-process — les tests `prepare_handle` passent leurs valeurs directes).
    const PROVIDER_LABELS: &str = r#"{"app":"web","team":"platform"}"#;
    const PROVIDER_OWNER_UID: &str = "owner-uid-1";

    fn wire_providers_once() {
        set_get_labels(Box::new(|| {
            Some(serde_json::from_str(PROVIDER_LABELS).unwrap_or(serde_json::Value::Null))
        }));
        set_get_owner(Box::new(|| {
            Some(serde_json::json!({
                "apiVersion": "v1", "kind": "ConfigMap", "name": "owner-cm", "uid": PROVIDER_OWNER_UID
            }))
        }));
        set_get_owner_ns(Box::new(|| Some("app".to_string())));
    }

    // create sur handle ns `app` (== ownerNs) : labels FUSIONNÉS (clés existantes
    // gardées, absentes ajoutées), owner APPENDU en fin d'array — lu sur le corps
    // réellement parti au serveur.
    #[test]
    fn create_sends_merged_labels_and_appended_owner_on_the_wire() {
        wire_providers_once();
        let (generic, seen, rt, responder) = generic_over_mock(Some("app"), vec![(201, pod_body("c1"))]);
        let data: serde_json::Map<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": { "name": "c1", "labels": { "app": "mine" } }
        }))
        .unwrap();
        generic.create(data).expect("le create est servi");
        responder.abort();
        drop(rt);
        let lines = seen_lines(&seen);
        let body: serde_json::Value =
            serde_json::from_str(lines[0].split('|').nth(2).expect("corps capturé")).expect("corps JSON");
        assert_eq!(body["metadata"]["labels"]["app"], "mine", "clé existante GARDÉE");
        assert_eq!(
            body["metadata"]["labels"]["team"], "platform",
            "clé absente AJOUTÉE depuis le provider"
        );
        let owners = body["metadata"]["ownerReferences"]
            .as_array()
            .expect("ownerReferences présente");
        assert_eq!(owners.last().expect("appendu EN FIN")["uid"], PROVIDER_OWNER_UID);
        assert!(lines[0].starts_with("POST /api/v1/namespaces/app/pods"));
    }

    // FACE SCRIPT (Tasks k8s.sdd : « injection labels/owner EN SCRIPT ») — même
    // `prepare_handle` partagé, joué ici par `create` enregistré sur l'engine.
    #[test]
    fn rhai_script_injects_merged_labels_and_appended_owner_on_the_wire() {
        wire_providers_once();
        let (generic, seen, rt, responder) = generic_over_mock(Some("app"), vec![(201, pod_body("c1"))]);
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        let mut scope = rhai::Scope::new();
        scope.push("h", generic);
        let _ = engine
            .eval_with_scope::<Dynamic>(
                &mut scope,
                r#"h.create(#{
                    apiVersion: "v1", kind: "ConfigMap",
                    metadata: #{ name: "c1", labels: #{ app: "mine" } }
                })"#,
            )
            .expect("le create du script est servi");
        responder.abort();
        drop(rt);
        let lines = seen_lines(&seen);
        let body: serde_json::Value =
            serde_json::from_str(lines[0].split('|').nth(2).expect("corps capturé")).expect("corps JSON");
        assert_eq!(
            body["metadata"]["labels"]["app"], "mine",
            "clé existante GARDÉE (script)"
        );
        assert_eq!(
            body["metadata"]["labels"]["team"], "platform",
            "clé absente AJOUTÉE depuis le provider (script)"
        );
        assert_eq!(
            body["metadata"]["ownerReferences"]
                .as_array()
                .expect("ownerReferences présente (script)")
                .last()
                .expect("appendu EN FIN")["uid"],
            PROVIDER_OWNER_UID
        );
    }

    // Les `rhai_*` lecture rendent le DOCOBJET COMPLET / la LISTE ENTIÈRE (apiVersion/
    // kind/metadata/items inclus) — jamais le `data` nu (k8s.sdd `Returns`).
    #[test]
    fn rhai_get_and_list_return_the_complete_docobjects_not_bare_data() {
        let (generic, _seen, rt, responder) =
            generic_over_mock(Some("app"), vec![(200, pod_list(&["a", "b"]))]);
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        let mut scope = rhai::Scope::new();
        scope.push("h", generic);
        let listed = engine
            .eval_with_scope::<Dynamic>(&mut scope, "h.list()")
            .expect("la liste du script est servie");
        let lv = serde_json::to_value(&listed).expect("liste sérialisable");
        assert_eq!(lv["apiVersion"], "v1", "la LISTE ENTIÈRE : apiVersion inclus");
        assert_eq!(lv["kind"], "PodList", "la LISTE ENTIÈRE : kind inclus");
        assert!(lv["metadata"].is_object(), "la LISTE ENTIÈRE : metadata incluse");
        assert_eq!(lv["items"].as_array().expect("items").len(), 2);
        responder.abort();
        drop(rt);
    }

    // ownerNs ≠ ns du handle : ownerReferences ABSENT — silent ; labels TOUJOURS.
    #[test]
    fn owner_namespace_mismatch_drops_the_owner_and_keeps_labels() {
        wire_providers_once();
        let (generic, seen, rt, responder) = generic_over_mock(Some("other"), vec![(201, pod_body("c1"))]);
        let data: serde_json::Map<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1", "kind": "ConfigMap", "metadata": { "name": "c1" }
        }))
        .unwrap();
        generic.create(data).expect("le create est servi");
        responder.abort();
        drop(rt);
        let body: serde_json::Value =
            serde_json::from_str(seen_lines(&seen)[0].split('|').nth(2).expect("corps")).unwrap();
        assert!(
            body["metadata"].get("ownerReferences").is_none(),
            "ownerNs ({}) ≠ ns du handle (other) : ownerReferences ABSENT",
            "app"
        );
        assert_eq!(body["metadata"]["labels"]["team"], "platform", "labels TOUJOURS");
    }

    // ── Scenario « patch et apply = SSA forcé fieldManager client_name » ──────
    // La valeur exacte posée par le consumer (« my-app.example.com ») et la PANIC
    // client_name jamais posé voyagent au FILS `field_manager…` (État global frais).
    // In-process : forme des params (force, content-type SSA, PUT nu, 409 nu).
    #[test]
    fn patch_is_forced_ssa_apply_with_the_client_name_as_manager() {
        crate::set_client_name(|| "vynil-core-tests".to_string());
        let manager = crate::get_client_name();
        let (generic, seen, rt, responder) = generic_over_mock(Some("app"), vec![(200, pod_body("n1"))]);
        let data: serde_json::Map<String, serde_json::Value> =
            serde_json::from_value(serde_json::json!({"apiVersion":"v1","kind":"Pod"})).unwrap();
        generic.patch("n1", data).expect("le patch SSA est servi");
        responder.abort();
        drop(rt);
        let line = seen_lines(&seen).remove(0);
        let head = line.split('|').next().expect("méthode+URL");
        assert!(
            head.starts_with("PATCH "),
            "jamais MergePatch/JSONPatch : PATCH attendu : {head}"
        );
        assert!(head.contains("force=true"), "force posé : {head}");
        assert!(
            head.contains(&format!("fieldManager={manager}")),
            "fieldManager = client_name ({manager}) : {head}"
        );
        assert!(
            line.contains("application/apply-patch+yaml"),
            "content-type SSA Apply : {line}"
        );
    }

    // replace = PUT nu : aucun param SSA, et le 409 d'un objet concurrent (sans
    // resourceVersion) remonte NU — AUCUNE prélecture (une seule requête vue).
    #[test]
    fn replace_is_a_plain_put_and_the_409_is_bare_without_preread() {
        let (generic, seen, rt, responder) =
            generic_over_mock(Some("app"), vec![(409, status_body(409, "Conflict"))]);
        let data: serde_json::Map<String, serde_json::Value> = serde_json::from_value(serde_json::json!({
            "apiVersion": "v1", "kind": "Pod", "metadata": { "name": "n1" }
        }))
        .unwrap();
        let err = generic
            .replace("n1", data)
            .expect_err("le 409 sans resourceVersion doit remonter");
        responder.abort();
        drop(rt);
        assert!(err.to_string().starts_with("K8s error: "), "conflit nu : {err}");
        let lines = seen_lines(&seen);
        assert_eq!(lines.len(), 1, "aucune prélecture, aucun retry");
        let head = lines[0].split('|').next().expect("tête");
        assert!(head.starts_with("PUT "), "PUT attendu : {head}");
        assert!(
            !head.contains("fieldManager") && !head.contains("force="),
            "PUT nu, jamais de params SSA : {head}"
        );
    }

    // ── Scenario « apply replie un Job immuable déjà complet, pas un autre » ──
    // Faux serveur « jobs » : le PATCH (apply) rate toujours sur « immutable » ; le
    // GET de repli sert `served_job`. La décision (repli ou erreur) est rendue par
    // `job_is_completed` sur ce GET.
    fn jobs_over_mock(
        served_job: &'static str,
    ) -> (
        K8sGeneric,
        Seen,
        tokio::runtime::Runtime,
        tokio::task::JoinHandle<()>,
    ) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let seen: Seen = Arc::default();
        let (mock_service, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
        let ar = ApiResource {
            group: "batch".to_string(),
            version: "v1".to_string(),
            api_version: "batch/v1".to_string(),
            kind: "Job".to_string(),
            plural: "jobs".to_string(),
        };
        let client = rt.block_on(async { kube::Client::new(mock_service, "ns") });
        let api: Api<DynamicObject> = Api::namespaced_with(client, "app", &ar);
        let generic = K8sGeneric {
            api: Some(api),
            ns: Some("app".to_string()),
            scope: Scope::Namespaced,
            kind: "Job".to_string(),
            ctx: Context::Global,
        };
        let seen2 = Arc::clone(&seen);
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            loop {
                let Some((req, send)) = handle.next_request().await else {
                    return;
                };
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                seen2
                    .lock()
                    .unwrap()
                    .extend(std::iter::once(format!("{method} {path}")));
                if method == http::Method::PATCH {
                    send.send_response(http_json(
                        422,
                        r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"Job.batch \"j1\" is invalid: field spec.template: Invalid value: field spec.template is immutable","reason":"Invalid","code":422}"#,
                    ));
                } else {
                    send.send_response(http_json(200, served_job));
                }
            }
        });
        (generic, seen, rt, responder)
    }

    fn job_data(kind: &str) -> serde_json::Map<String, serde_json::Value> {
        serde_json::from_value(serde_json::json!({
            "apiVersion": "batch/v1", "kind": kind, "metadata": { "name": "j1" },
            "spec": { "template": { "spec": {
                "containers": [{ "name": "c", "image": "i" }], "restartPolicy": "Never"
            } } }
        }))
        .unwrap()
    }

    const JOB_COMPLETED: &str = r#"{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"j1"},"status":{"completionTime":"2026-01-01T00:00:00Z"}}"#;
    const JOB_SUCCEEDED_ALONE: &str = r#"{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"j1"},"status":{"succeeded":1,"completions":3}}"#;
    const JOB_NOT_COMPLETED: &str = r#"{"apiVersion":"batch/v1","kind":"Job","metadata":{"name":"j1"},"status":{"conditions":[{"type":"Complete","status":"False"}]}}"#;

    // Repli : l'apply rate sur « immutable » ET le GET actuel est complété → RETOUR
    // Ok de l'objet GET (avec completionTime), pas de la version envoyée (sans status).
    #[test]
    fn apply_falls_back_to_the_current_object_on_a_completed_immutable_job() {
        crate::set_client_name(|| "vynil-core-tests".to_string());
        let (generic, seen, rt, responder) = jobs_over_mock(JOB_COMPLETED);
        let out = generic
            .apply("j1", job_data("Job"))
            .expect("le Job déjà complet ne doit pas faire échouer l'apply");
        responder.abort();
        drop(rt);
        assert_eq!(
            out.data["status"]["completionTime"],
            serde_json::json!("2026-01-01T00:00:00Z"),
            "c'est l'objet GET actuel qui est rendu (pas la version envoyée)"
        );
        let lines = seen_lines(&seen);
        assert_eq!(lines, vec![
            "PATCH /apis/batch/v1/namespaces/app/jobs/j1",
            "GET /apis/batch/v1/namespaces/app/jobs/j1"
        ]);
    }

    // `succeeded > 0` seul ne suffit plus à masquer l'erreur (décision actée), et
    // `Complete=False` sans completionTime non plus.
    #[test]
    fn apply_keeps_the_error_when_completion_is_not_proven() {
        crate::set_client_name(|| "vynil-core-tests".to_string());
        for served in [JOB_SUCCEEDED_ALONE, JOB_NOT_COMPLETED] {
            let (generic, _seen, rt, responder) = jobs_over_mock(served);
            let err = generic
                .apply("j1", job_data("Job"))
                .expect_err("la complétude n'est pas prouvée : l'erreur reste");
            responder.abort();
            drop(rt);
            let text = err.to_string();
            assert!(
                text.contains("K8s error") && text.contains("immutable"),
                "l'erreur KubeError d'origine est rendue telle quelle, obtenu : {text}"
            );
        }
    }

    // Comparaison du `kind` EXACTE, sensible à la casse : `kind: job` minuscule ne
    // déclenche AUCUN repli (le GET de repli, même complet, ne doit pas être lu).
    #[test]
    fn apply_lowercase_job_kind_gets_no_fallback() {
        crate::set_client_name(|| "vynil-core-tests".to_string());
        let (generic, _seen, rt, responder) = jobs_over_mock(JOB_COMPLETED);
        let err = generic
            .apply("j1", job_data("job"))
            .expect_err("le repli compare le kind en exact");
        responder.abort();
        drop(rt);
        assert!(err.to_string().contains("immutable"), "erreur conservée : {err}");
    }

    // ══ Fils ════════════════════════════════════════════════════════════════════
    // État global frais exigé (providers/`CLIENT_NAME` jamais posés, LazyLock à
    // hydrater sur mock) : patron ./oci.rs.

    fn spawn_k8s_child(marker: &'static str, test_path: &str) -> String {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .arg(test_path)
            .arg("--exact")
            .arg("--nocapture")
            .env_clear()
            .env(marker, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        assert!(
            out.status.success() && stdout.contains(CHILD_ASSERTED),
            "le fils {test_path} doit avoir passé ses assertions : statut {:?}\n--- stdout ---{stdout}\n--- stderr ---{stderr}",
            out.status
        );
        stdout
    }

    // ── Scenario « provider premier gagne, context_is_wired complet seul suffit »
    // + « sans provider, chaque premier touch panique avec son message » (CLIENT).
    #[test]
    fn unwired_context_and_provider_first_wins_lock_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_UNWIRED_CHILD";
        if std::env::var_os(MARKER).is_some() {
            assert!(!context_is_wired(), "processus frais : rien de câblé");
            let boom = std::panic::catch_unwind(|| {
                let _ = &*CLIENT;
            });
            let payload = boom.expect_err("touch de CLIENT sans provider : panic contractée");
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            assert!(
                msg.contains("k8s context not initialized"),
                "message de panic attendu, obtenu : {msg}"
            );
            let f: Box<dyn Fn() -> Client + Send + Sync> =
                Box::new(|| unreachable!("le provider posé ne doit jamais être lu ici"));
            set_get_client(f);
            // Premier gagne, second SILENCIEUSEMENT ignoré (`OnceLock::set().ok()`).
            set_get_client(Box::new(|| {
                unreachable!("le second provider ne doit jamais être lu")
            }));
            set_get_labels(Box::new(|| None));
            set_get_owner(Box::new(|| None));
            set_get_owner_ns(Box::new(|| None));
            assert!(
                !context_is_wired(),
                "les 4 providers sans client_name ne suffisent PAS (un seul manque → faux)"
            );
            crate::set_client_name(|| "child.example.com".to_string());
            assert!(context_is_wired(), "les cinq posés : vrai");
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::unwired_context_and_provider_first_wins_lock_in_a_fresh_process",
        );
    }

    // ── Scenario « sans provider… CACHE » + garde de cache de `update_cache`.
    // Le timeout 60 s (`E_DISCOVERY_TIMEOUT`) n'est PAS verrouillable ici : la
    // constante `from_mins(1)` est codée et `tokio/time` sans `test-util` (pas
    // d'horloge figée) — mesuré, consigné au rapport. La voie échec (ancien cache
    // gardé, aucune panic, CACHE jamais peuplé par un update raté) est verrouillée.
    #[test]
    fn cache_panic_is_final_and_update_cache_keeps_the_cache_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_CACHE_CHILD";
        if std::env::var_os(MARKER).is_some() {
            // Discovery TOUJOURS entravée : /apis répond 500 (après le 403 du
            // listage APIService, voie douce déjà verrouillée in-process).
            let (mock_service, handle) =
                tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let factory: Box<dyn Fn() -> Client + Send + Sync> = {
                let svc = mock_service.clone();
                Box::new(move || kube::Client::new(svc.clone(), "ns"))
            };
            set_get_client(factory);
            set_get_labels(Box::new(|| None));
            set_get_owner(Box::new(|| None));
            set_get_owner_ns(Box::new(|| None));
            crate::set_client_name(|| "child.example.com".to_string());
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let responder = rt.spawn(async move {
                let mut handle = std::pin::pin!(handle);
                loop {
                    let Some((req, send)) = handle.next_request().await else {
                        return;
                    };
                    let path = req.uri().path().to_string();
                    if path == "/apis" {
                        send.send_response(http_json(500, &status_body(500, "InternalFailure")));
                    } else {
                        send.send_response(http_json(403, &status_body(403, "Forbidden")));
                    }
                }
            });
            let boom1 = rt
                .block_on(rt.spawn(async {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = &*CACHE;
                    }))
                }))
                .unwrap();
            let p1 = boom1.expect_err("CACHE sans discovery : panic contractée");
            let m1 = p1
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p1.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            assert!(
                m1.contains("create discovery (excluding api-services)"),
                "message de la panic d'infrastructure, obtenu : {m1}"
            );
            // `update_cache` sur le pont jouable (worker multi-thread) : discovery
            // rate → warn famille E_DISCOVERY_WARN « keeping old cache », AUCUNE
            // panic, CACHE jamais écrit.
            // Capture confinée au fil DANS la tâche spawn (`crate::test_capture`,
            // `src/test_capture.sdd`) : les évènements reviennent par le JoinHandle.
            let warns = rt
                .block_on(rt.spawn(async move {
                    let ((), events) = crate::test_capture::capture_events(update_cache);
                    crate::test_capture::messages(&events)
                }))
                .unwrap();
            assert!(
                warns
                    .iter()
                    .any(|w| w.contains("E_DISCOVERY_WARN: update_k8s_crd_cache failed")
                        && w.contains("keeping old cache")),
                "le warn de l'échec (garde de l'ancien cache) est attendu, capturés : {warns:?}"
            );
            // La garde est Observable : CACHE n'a jamais été peuplé (un update raté
            // n'y écrit pas) — le prochain touch panique à nouveau, sur le poison
            // définitif du LazyLock (« previously poisoned »), seconde preuve que
            // rien n'a été écrit dans le cache.
            let boom2 = rt
                .block_on(rt.spawn(async {
                    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let _ = &*CACHE;
                    }))
                }))
                .unwrap();
            let p2 = boom2.expect_err("la panique CACHE est définitive");
            let m2 = p2
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p2.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            assert!(
                m2.contains("LazyLock") && m2.contains("poisoned"),
                "seconde panique : poison définitif du LazyLock attendu, obtenu : {m2}"
            );
            responder.abort();
            drop(rt);
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::cache_panic_is_final_and_update_cache_keeps_the_cache_in_a_fresh_process",
        );
    }

    // ── Scenarios « discovery survit au listage APIService » (voie échec, en
    // in-process impossible sans hydrater CLIENT globalement : fils dédié qui la
    // joue AVANT tout CACHE) + « new_ns insensible et pluriel, min-lexicographique
    // tranche, zéro appel » + « new_global = toutes les namespaces » face CACHE +
    // l'usage du handle non résolu en script.

    /// Faux API server du fils résolution : listage `APIService` RATE (403, voie
    /// douce), `/apis` sert le groupe `acme.io`, `/api/v1` le cœur (pods/Pod
    /// namespaced, nodes/Node cluster, mods/Mod namespaced), `/apis/acme.io/v1`
    /// le CRD `Pod`/`pods` ; tout le reste est un List vide.
    fn spawn_cache_child_api(
        rt: &tokio::runtime::Runtime,
        handle: tower_test::mock::Handle<http::Request<Body>, http::Response<Body>>,
        seen: Seen,
    ) -> tokio::task::JoinHandle<()> {
        rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            loop {
                let Some((req, send)) = handle.next_request().await else { return };
                let path = req.uri().path().to_string();
                seen.lock()
                    .unwrap()
                    .extend(std::iter::once(format!("GET {path}")));
                let body: (&str, u16) = match path.as_str() {
                    "/apis/apiregistration.k8s.io/v1/apiservices" => {
                        (&status_body(403, "Forbidden"), 403)
                    }
                    "/apis" => (
                        r#"{"kind":"APIGroupList","apiVersion":"v1","groups":[{"name":"acme.io","versions":[{"groupVersion":"acme.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"acme.io/v1","version":"v1"}}]}"#,
                        200,
                    ),
                    "/apis/acme.io/v1" => (
                        r#"{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"acme.io/v1","resources":[{"name":"pods","singularName":"","namespaced":true,"kind":"Pod","verbs":["get","list"]}]}"#,
                        200,
                    ),
                    "/api" => (r#"{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[]}"#, 200),
                    "/api/v1" => (
                        r#"{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":[{"name":"pods","singularName":"","namespaced":true,"kind":"Pod","verbs":["get","list"]},{"name":"nodes","singularName":"","namespaced":false,"kind":"Node","verbs":["get","list"]},{"name":"mods","singularName":"","namespaced":true,"kind":"Mod","verbs":["get","list"]}]}"#,
                        200,
                    ),
                    _ => (
                        r#"{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":"9"},"items":[]}"#,
                        200,
                    ),
                };
                send.send_response(http_json(body.1, body.0));
            }
        })
    }

    /// Phase 1 du fils résolution : les faces CACHE jouent par l'engine sur un
    /// worker (unique pont jouable sans cluster, le CACHE s'hydrate là).
    fn run_cache_child_script_faces(rt: &tokio::runtime::Runtime) {
        rt.block_on(rt.spawn(async {
            let mut engine = Engine::new();
            k8s_rhai_register(&mut engine);
            // l. 571-575 : PODS/Pod/pods, ns app → TOUS le cœur min-lex.
            for name in ["PODS", "Pod", "pods"] {
                let _ = engine
                    .eval::<Dynamic>(&format!("let g = k8s_resource(\"{name}\", \"app\"); g.list();"))
                    .unwrap_or_else(|e| panic!("résolution {name} : {e}"));
            }
            // scope de la RESOURCE, et `nodes` cluster-wide :
            assert_eq!(
                engine
                    .eval::<String>(r#"k8s_resource("PODS","app").scope"#)
                    .unwrap(),
                "namespace"
            );
            let _ = engine.eval::<Dynamic>(r#"k8s_resource("nodes").list()"#).unwrap();
            // l. 580-588 : global = toutes namespaces ; ns vide = sans ns ;
            // « v1 » sans `/` résout simple (mod → cœur) ; groupe/version
            // explicite → URL du groupe.
            let _ = engine.eval::<Dynamic>(r#"k8s_resource("pods").list()"#).unwrap();
            let _ = engine
                .eval::<Dynamic>(r#"k8s_resource("pods", "").list()"#)
                .unwrap();
            let _ = engine
                .eval::<Dynamic>(r#"k8s_resource("v1", "mod", "app").list()"#)
                .unwrap();
            let _ = engine
                .eval::<Dynamic>(r#"k8s_resource("acme.io/v1", "Pod", "app").list()"#)
                .unwrap();
            // l. 576-578 : handle non résolu — construction OK, `get` rate
            // À L'USAGE en « Unsupported method », `exist` rend faux.
            assert!(
                !engine
                    .eval::<bool>(r#"k8s_resource("nope","app").exist()"#)
                    .unwrap(),
                "non résolu : exist faux SANS erreur"
            );
            let err = engine
                .eval::<()>(r#"k8s_resource("nope","app").get("x")"#)
                .expect_err("l'usage du non résolu rate à l'usage");
            assert!(
                err.to_string().contains("Unsupported method"),
                " Unsupported method attendu à l'usage, obtenu : {err}"
            );
        }))
        .unwrap();
    }

    #[test]
    fn cache_resolution_ambiguity_and_scripts_lock_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_RESOLVE_CHILD";
        if std::env::var_os(MARKER).is_some() {
            // CACHE artificiel servi par faux API server (table dans
            // `spawn_cache_child_api`). Le listage APIService RATE (403) : la
            // voie douce « warn + sans exclusions » est verrouillée en phase 0.
            let (mock_service, handle) =
                tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let factory: Box<dyn Fn() -> Client + Send + Sync> = {
                let svc = mock_service.clone();
                Box::new(move || kube::Client::new(svc.clone(), "ns"))
            };
            set_get_client(factory);
            set_get_labels(Box::new(|| None));
            set_get_owner(Box::new(|| None));
            set_get_owner_ns(Box::new(|| None));
            crate::set_client_name(|| "child.example.com".to_string());
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let seen: Seen = Arc::default();
            let responder = spawn_cache_child_api(&rt, handle, Arc::clone(&seen));
            // Phase 0 — voie douce du listage APIService (SCENARIO l. 562-564) :
            // `async_populate_cache` directement (CACHE jamais touché) : UN warn
            // « cannot list APIServices », discovery SANS exclusions, sans échec.
            // Le pont de `build_client` exige un worker multi-thread (le runtime
            // temporaire de `rt::block_on` est `current_thread` et le refuserait) :
            // la phase 0 se joue donc sur le worker, comme la phase 1.
            // Capture confinée au fil DANS la tâche spawn (`crate::test_capture`,
            // `src/test_capture.sdd`) : le résultat de discovery et les évènements
            // reviennent par le JoinHandle.
            let (disco, events) = rt
                .block_on(rt.spawn(async move {
                    crate::test_capture::capture_events(|| {
                        crate::rt::block_on(async_populate_cache(&Context::Global))
                            .expect("le pont sert sur le worker")
                            .expect("la discovery réussit SANS exclusions malgré le listage raté")
                    })
                }))
                .unwrap();
            let warns = crate::test_capture::messages(&events);
            assert!(
                warns
                    .iter()
                    .any(|w| w.contains("E_DISCOVERY_WARN: cannot list APIServices")),
                "le warn de survie est attendu, capturés : {warns:?}"
            );
            assert!(
                disco.groups().any(|g| g.name() == "acme.io"),
                "le listage raté n'exclut RIEN : acme.io reste présent"
            );
            // Phase 1 — résolution par CACHE, AUCUN appel hors discovery/listes
            // verrouillées ci-dessous.
            run_cache_child_script_faces(&rt);
            responder.abort();
            let lines = seen.lock().unwrap().clone();
            let lists: Vec<&String> = lines
                .iter()
                .filter(|l| {
                    l.starts_with("GET /api/v1/namespaces/app/pods")
                        || l.starts_with("GET /apis/acme.io/v1/namespaces/app/pods")
                        || l.starts_with("GET /api/v1/pods")
                        || l.starts_with("GET /api/v1/nodes")
                        || l.starts_with("GET /api/v1/namespaces/app/mods")
                })
                .collect();
            assert_eq!(
                lists
                    .iter()
                    .filter(|l| l.as_str() == "GET /api/v1/namespaces/app/pods")
                    .count(),
                3,
                "PODS/Pod/pods résolvent au CŒUR (min-lexicographique cœur=\"\"), lignes : {lists:?}"
            );
            assert!(
                lists.iter().any(|l| l.as_str() == "GET /api/v1/nodes"),
                "nodes (cluster) : URL sans namespace, lignes : {lists:?}"
            );
            assert!(
                lists.iter().filter(|l| l.as_str() == "GET /api/v1/pods").count() >= 2,
                "global et ns vide = toutes namespaces (deux listes sans segment), lignes : {lists:?}"
            );
            assert!(
                lists
                    .iter()
                    .any(|l| l.as_str() == "GET /api/v1/namespaces/app/mods"),
                "« v1 » sans `/` : résolution simple cœur, lignes : {lists:?}"
            );
            assert!(
                lists
                    .iter()
                    .any(|l| l.as_str() == "GET /apis/acme.io/v1/namespaces/app/pods"),
                "groupe explicite acme.io servi, lignes : {lists:?}"
            );
            drop(rt);
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::cache_resolution_ambiguity_and_scripts_lock_in_a_fresh_process",
        );
    }

    // ── Scenario « patch et apply = SSA forcé fieldManager client_name » — faces
    // globales fraîches : valeur posée « my-app.example.com » et PANIC jamais posé
    // traversant l'engine (non convertie en erreur Rhai).
    #[test]
    fn field_manager_comes_from_client_name_and_its_absence_panics_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_FM_CHILD";
        if std::env::var_os(MARKER).is_some() {
            let (generic, seen, rt, responder) = generic_over_mock(Some("app"), vec![(200, pod_body("n1"))]);
            let mut engine = Engine::new();
            k8s_rhai_register(&mut engine);
            let data = {
                let e = Engine::new();
                e.eval::<rhai::Dynamic>("#{ a: 1 }").unwrap()
            };
            // Phase A — client_name JAMAIS appelé : la panic client_name.rs
            // traverse l'engine (le script joue la méthode enregistrée) —
            // catch_unwind la capture, elle n'est PAS une erreur Rhai.
            let boom = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let mut scope = rhai::Scope::new();
                scope.push("h", generic.clone());
                scope.push("data", data.clone());
                let _ = engine
                    .eval_with_scope::<Dynamic>(&mut scope, r#"h.patch("n1", data)"#)
                    .expect("aucune erreur Rhai attendue : c'est la PANIC qui traverse");
            }));
            let payload = boom.expect_err("la panic du client name traverse l'engine");
            let msg = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            assert!(
                msg.contains("client name not configured"),
                "la panic contractuelle de client_name.rs, obtenue : {msg}"
            );
            // Phase B — valeur posée : fieldManager exact + force + SSA content-type.
            crate::set_client_name(|| "my-app.example.com".to_string());
            let mut scope = rhai::Scope::new();
            scope.push("h", generic);
            scope.push("data", data);
            let _ = engine
                .eval_with_scope::<Dynamic>(&mut scope, r#"h.patch("n1", data)"#)
                .expect("le patch SSA passe une fois le client name posé");
            responder.abort();
            drop(rt);
            let lines = seen_lines(&seen);
            let head = lines[0].split('|').next().expect("tête");
            assert!(
                head.starts_with("PATCH ")
                    && head.contains("fieldManager=my-app.example.com")
                    && head.contains("force=true"),
                "fieldManager posé + force, obtenu : {head}"
            );
            assert!(
                lines[0].contains("application/apply-patch+yaml"),
                "SSA Apply : {}",
                lines[0]
            );
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::field_manager_comes_from_client_name_and_its_absence_panics_in_a_fresh_process",
        );
    }

    // ── Scenario « workloads — ns/name obligatoires, typo get_deamonset » : face
    // typée des quatre constructeurs — `ns` vide traité comme absent (toutes
    // namespaces), AUCUN segment `default` ; et K8sRaw en script par le renommé
    // `get_cluster_version` sur le RAW_CLIENT hydraté de mock (CLIENT/RAW_CLIENT
    // LazyLock : fils, état frais).
    /// Faux API server du fils workloads : GET d'un workload par nom (Deploy/Job/
    /// Sts/Ds selon le segment d'URL), `/version` pour le raw, 404 ailleurs.
    fn spawn_workload_child_api(
        rt: &tokio::runtime::Runtime,
        handle: tower_test::mock::Handle<http::Request<Body>, http::Response<Body>>,
        seen: Seen,
    ) -> tokio::task::JoinHandle<()> {
        rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            loop {
                let Some((req, send)) = handle.next_request().await else {
                    return;
                };
                let path = req.uri().path().to_string();
                seen.lock()
                    .unwrap()
                    .extend(std::iter::once(format!("GET {path}")));
                let kind = if path.contains("deployments") {
                    "Deployment"
                } else if path.contains("jobs") {
                    "Job"
                } else if path.contains("statefulsets") {
                    "StatefulSet"
                } else if path.contains("daemonsets") {
                    "DaemonSet"
                } else if path == "/version" {
                    send.send_response(http_json(
                        200,
                        r#"{"major":"1","minor":"31","gitVersion":"v1.31.0"}"#,
                    ));
                    continue;
                } else {
                    send.send_response(http_json(404, &status_body(404, "Not Found")));
                    continue;
                };
                let name = path.rsplit('/').next().unwrap_or("?").to_string();
                let api_version = if kind == "Job" { "batch/v1" } else { "apps/v1" };
                send.send_response(http_json(
                    200,
                    &format!(
                        r#"{{"apiVersion":"{api_version}","kind":"{kind}","metadata":{{"name":"{name}"}}}}"#
                    ),
                ));
            }
        })
    }

    #[test]
    fn workload_empty_namespace_and_raw_script_lock_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_WORKLOAD_CHILD";
        if std::env::var_os(MARKER).is_some() {
            let (mock_service, handle) =
                tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let factory: Box<dyn Fn() -> Client + Send + Sync> = {
                let svc = mock_service.clone();
                Box::new(move || kube::Client::new(svc.clone(), "ns"))
            };
            set_get_client(factory);
            set_get_labels(Box::new(|| None));
            set_get_owner(Box::new(|| None));
            set_get_owner_ns(Box::new(|| None));
            crate::set_client_name(|| "child.example.com".to_string());
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let seen: Seen = Arc::default();
            let responder = spawn_workload_child_api(&rt, handle, Arc::clone(&seen));
            // Hydratation des LazyLock SUR le worker (le `tower::Buffer` de
            // `Client::new` se spawn à la construction, il doit vivre sur `rt`).
            rt.block_on(rt.spawn(async {
                let _a = &*CLIENT;
                let _b = &*RAW_CLIENT;
            }))
            .unwrap();
            // Face ns renseignée (contrôle) : URL namespacée.
            K8sDeploy::get_deployment("app".to_string(), "web".to_string()).expect("deploy ns app");
            // Face typée `ns` vide → TRAITÉE COMME ABSENTE (toutes namespaces,
            // aucun `default`) — l. 674-677, verrou voyageant avec l'implémentation
            // (Tasks k8s.sdd : aucun rouge d'abord possible sans seam).
            K8sDeploy::get_deployment(String::new(), "web".to_string()).expect("deploy ns vide");
            K8sJob::get_job(String::new(), "j1".to_string()).expect("job ns vide");
            K8sStatefulSet::get_sts(String::new(), "db".to_string()).expect("sts ns vide");
            K8sDaemonSet::get_deamonset(String::new(), "d".to_string()).expect("ds ns vide");
            // K8sRaw en script par le NOM RENOMMÉ `get_cluster_version` (l. 662-667).
            let mut engine = Engine::new();
            k8s_rhai_register(&mut engine);
            let major = engine
                .eval::<String>(r"let r = new_k8s_raw(); r.get_cluster_version().major")
                .expect("get_cluster_version en script");
            assert_eq!(major, "1", "le corps JSON seul traverse le renommé");
            responder.abort();
            drop(rt);
            let lines = seen_lines(&seen);
            for want in [
                "GET /apis/apps/v1/namespaces/app/deployments/web",
                "GET /apis/apps/v1/deployments/web",
                "GET /apis/batch/v1/jobs/j1",
                "GET /apis/apps/v1/statefulsets/db",
                "GET /apis/apps/v1/daemonsets/d",
                "GET /version",
            ] {
                assert!(
                    lines.iter().any(|l| l == want),
                    "URL attendue {want} absente, vues : {lines:?}"
                );
            }
            assert!(
                !lines
                    .iter()
                    .any(|l| l.contains("namespaces//") || l.contains("/default/")),
                "ns vide : aucun segment vide ni `default`, vues : {lines:?}"
            );
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::workload_empty_namespace_and_raw_script_lock_in_a_fresh_process",
        );
    }

    // ── Scenario « K8sRaw passe l'URL verbatim et ne rend que le corps JSON » —
    // faces d'erreur sur seam dédiée : le Status 404 porte message/raison/code dans
    // le texte ; un corps texte CASSE @serde_json (jamais rendu comme chaîne).
    #[test]
    fn raw_404_carries_the_status_text_and_a_text_body_breaks_serde() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut raw, handle) = rt.block_on(async { mocked_raw() });
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let Some((_req, send)) = handle.next_request().await else {
                return;
            };
            send.send_response(http_json(404, &status_body(404, "Not Found")));
            std::future::pending::<()>().await;
        });
        let err = raw
            .rhai_get_url("/nope".to_string())
            .expect_err("le 404 rend une erreur");
        responder.abort();
        drop(rt);
        let text = err.to_string();
        assert!(
            text.contains("(404)") || text.contains("404"),
            "le texte porte le code du Status : {text}"
        );
        assert!(
            text.contains("Not Found"),
            "message/raison du Status portés : {text}"
        );
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut raw, handle) = rt.block_on(async { mocked_raw() });
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let Some((_req, send)) = handle.next_request().await else {
                return;
            };
            send.send_response(
                http::Response::builder()
                    .status(200)
                    .header("Content-Type", "text/plain")
                    .body(Body::from(b"this is not json".to_vec()))
                    .unwrap(),
            );
            std::future::pending::<()>().await;
        });
        let out = raw.rhai_get_url("/text".to_string());
        responder.abort();
        drop(rt);
        match out {
            Err(e) => assert!(
                !e.to_string().contains("this is not json"),
                "le corps n'est JAMAIS rendu comme chaîne : {e}"
            ),
            Ok(v) => panic!("un corps texte ne doit pas passer la cassure serde_json : {v:?}"),
        }
    }

    // Face script du renommé `get_cluster_version` : appel réel (0 argument, GET
    // `/version` en dessous) sur moteur jouant `k8s_rhai_register`, K8sRaw
    // construit à la main sur mock — aucun LazyLock, aucun runtime ambiant (le
    // runtime dédié porte le `tower::Buffer`).
    #[test]
    fn raw_get_cluster_version_script_face_is_the_renamed_get_api_version() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (raw, handle) = rt.block_on(async { mocked_raw() });
        let seen: Seen = Arc::default();
        let seen2 = Arc::clone(&seen);
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            while let Some((req, send)) = handle.next_request().await {
                seen2
                    .lock()
                    .unwrap()
                    .extend(std::iter::once(format!("GET {}", req.uri().path())));
                send.send_response(http_json(
                    200,
                    r#"{"major":"1","minor":"31","gitVersion":"v1.31.0"}"#,
                ));
            }
        });
        let mut raw_engine = Engine::new();
        k8s_rhai_register(&mut raw_engine);
        let mut raw_scope = rhai::Scope::new();
        raw_scope.push("r", raw);
        assert_eq!(
            raw_engine
                .eval_with_scope::<String>(&mut raw_scope, r"r.get_cluster_version().major")
                .expect("le renommé est la face script de get_api_version"),
            "1"
        );
        responder.abort();
        drop(rt);
        assert_eq!(
            seen_lines(&seen),
            vec!["GET /version"],
            "le renommé joue le GET /version"
        );
    }

    // Scenario « K8sRaw passe l'URL verbatim » (face `get_url` elle-même) : la
    // relative part TALE QUELLE (méthode GET seule, chemin et query non réécrits).
    #[test]
    fn raw_get_url_passes_the_url_verbatim_on_the_wire() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut raw, handle) = rt.block_on(async { mocked_raw() });
        let seen: Seen = Arc::default();
        let seen2 = Arc::clone(&seen);
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            for _ in 0..2 {
                let Some((req, send)) = handle.next_request().await else {
                    return;
                };
                seen2
                    .lock()
                    .unwrap()
                    .extend(std::iter::once(format!("{} {}", req.method(), req.uri())));
                send.send_response(http_json(200, "{}"));
            }
            std::future::pending::<()>().await;
        });
        let _ = raw
            .rhai_get_url("/api/v1/namespaces/app/pods?labelSelector=app%3Dweb".to_string())
            .expect("la relative est servie");
        let _ = raw
            .rhai_get_url("http://localhost:9999/version".to_string())
            .expect("l'absolue est acceptée telle quelle");
        responder.abort();
        drop(rt);
        assert_eq!(
            seen_lines(&seen),
            vec![
                "GET /api/v1/namespaces/app/pods?labelSelector=app%3Dweb",
                // l'absolue passe VERBATIM au client tower (le mock voit l'URI
                // absolue telle quelle : rien n'est réécrit ni rejeté).
                "GET http://localhost:9999/version",
            ],
            "URL verbatim (GET seul, relatives et absolues non réécrites)"
        );
    }

    // `get_api_resources` = GET de `/apis` BRUT avec l'en-tête Discovery (les DEUX
    // versions apidiscovery v2+v2beta1), le CACHE n'est PAS consulté (handle construit
    // à la main : tout touch de CACHE paniquerait ici — `k8s context not initialized`).
    #[test]
    fn raw_get_api_resources_is_a_bare_apis_get_with_the_discovery_header() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut raw, handle) = rt.block_on(async { mocked_raw() });
        let seen: Seen = Arc::default();
        let seen2 = Arc::clone(&seen);
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            let Some((req, send)) = handle.next_request().await else {
                return;
            };
            let accept = req
                .headers()
                .get("Accept")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            seen2.lock().unwrap().extend(std::iter::once(format!(
                "{} {}|{}",
                req.method(),
                req.uri(),
                accept
            )));
            send.send_response(http_json(
                200,
                r#"{"kind":"APIGroupDiscoveryList","apiVersion":"apidiscovery.k8s.io/v2","items":[]}"#,
            ));
            std::future::pending::<()>().await;
        });
        let _ = raw.rhai_get_api_resources().expect("le /apis brut est servi");
        responder.abort();
        drop(rt);
        let line = &seen_lines(&seen)[0];
        assert!(
            line.starts_with("GET /apis|"),
            "GET BRUT de /apis, obtenu : {line}"
        );
        assert!(
            line.contains("apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList") && line.contains("v=v2beta1"),
            "les DEUX versions Discovery dans l'Accept, obtenu : {line}"
        );
    }

    // ── Scenario « workloads — spec/status absents UNIT » + verdict StatefulSet
    // (replicas absent compte 1, défaut Kubernetes) et `wait_available(0)` →
    // Elapsed immédiat.
    #[test]
    fn typed_workload_absent_status_is_unit_and_sts_replicas_default_counts_one() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (client, _handle) = rt.block_on(async {
            let (svc, h) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            (kube::Client::new(svc, "ns"), h)
        });
        let job_api: Api<Job> = Api::namespaced(client.clone(), "app");
        let mut kjob = K8sJob {
            api: job_api,
            obj: serde_json::from_value(serde_json::json!({
                "apiVersion": "batch/v1", "kind": "Job", "metadata": { "name": "j1" }
            }))
            .unwrap(),
        };
        let status = kjob.get_status().expect("get_status ne rate pas sans status");
        assert!(
            status.is_unit(),
            "status absent → Dynamic::UNIT, obtenu : {status:?}"
        );
        let mut kjob2 = K8sJob {
            api: Api::namespaced(client.clone(), "app"),
            obj: serde_json::from_value(serde_json::json!({
                "apiVersion": "batch/v1", "kind": "Job", "metadata": { "name": "j2" },
                "spec": { "template": { "spec": {
                    "containers": [{ "name": "c", "image": "i" }], "restartPolicy": "Never"
                } } }
            }))
            .unwrap(),
        };
        let spec = kjob2.get_spec().expect("get_spec sert le round-trip");
        assert!(spec.is_map(), "spec présent : map rendue, obtenu : {spec:?}");
        let spec_map = spec.try_cast::<rhai::Map>().expect("map");
        assert!(spec_map.contains_key("template"));
        drop(kjob2);
        drop(rt);
        // Verdict unitaire de la condition StatefulSet (l. 682-684 : replicas
        // absent = 1, défaut Kubernetes).
        let sts = |v: serde_json::Value| {
            serde_json::from_value::<k8s_openapi::api::apps::v1::StatefulSet>(v).unwrap()
        };
        let no_spec = sts(serde_json::json!({
            "apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"}
        }));
        let abs = sts(serde_json::json!({
            "apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"},
            "spec": { "serviceName": "s" },
            "status": { "availableReplicas": 0 }
        }));
        let match2 = sts(serde_json::json!({
            "apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"},
            "spec": { "serviceName": "s", "replicas": 2 },
            "status": { "availableReplicas": 2 }
        }));
        assert!(!K8sStatefulSet::is_sts_available().matches_object(Some(&no_spec)));
        assert!(
            !K8sStatefulSet::is_sts_available().matches_object(Some(&abs)),
            "replicas absent compte 1 (défaut Kubernetes) ≠ available 0 : FAUX"
        );
        assert!(K8sStatefulSet::is_sts_available().matches_object(Some(&match2)));
    }

    #[test]
    fn statefulset_wait_available_zero_is_immediate_elapsed() {
        let (mock_service, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = rt.block_on(async { kube::Client::new(mock_service, "ns") });
        // Aucune réponse jamais servie (recette `negative_timeout_is_immediate_elapsed`) :
        // le timeout 0 tranche avant toute liste, en Elapsed immédiat.
        let responder = rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            while handle.next_request().await.is_some() {
                std::future::pending::<()>().await;
            }
        });
        let api: Api<k8s_openapi::api::apps::v1::StatefulSet> = Api::namespaced(client, "app");
        let mut sts = K8sStatefulSet {
            api,
            obj: serde_json::from_value(serde_json::json!({
                "apiVersion":"apps/v1","kind":"StatefulSet","metadata":{"name":"db"},
                "spec": { "serviceName": "s" },
                "status": { "availableReplicas": 0 }
            }))
            .unwrap(),
        };
        let out = sts.wait_available(0);
        responder.abort();
        drop(rt);
        let err = out.expect_err("l'objet jamais prêt à timeout 0 doit échouer");
        assert!(
            err.to_string().contains("Elapsed wait error"),
            "timeout 0 → Elapsed immédiat (replicas absent = 1 ≠ available 0), obtenu : {err}"
        );
    }

    // ── Scenario « les trois registres, surface verrouillée par macro » —
    // positifs par appel sur handle CONSTRUIT À LA MAIN (aucune LazyLock jouée),
    // négatifs par `Function not found` (le nom jamais résolu n'est jamais appelé),
    // constructeurs workload par leur panic de pont (résolution de nom prouvée :
    // on ENTRE dans la fonction avant la panique contractée). Sous
    // `current_thread`, `update_k8s_crd_cache` joue la voie douce du pont (warn,
    // CACHE et CLIENT jamais touchés — même preuve que le verrou warn existant).

    /// Sonde négative de registre : le nom n'a jamais été résolu — l'erreur rendue
    /// est « Function not found » (jamais une erreur de fond, jamais un succès).
    fn expect_function_not_found(out: crate::RhaiRes<Dynamic>, script: &str) {
        let err = out.expect_err(&format!("{script} doit être inconnu du registre"));
        assert!(
            err.to_string().contains("Function not found"),
            "Function not found attendu pour {script}, obtenu : {err}"
        );
    }

    /// Les quatre constructeurs workload sont RÉSOLOS par le registre : sous
    /// `current_thread` sans provider, ils ENTRENT dans la fonction (leur panique
    /// d'infrastructure CLIENT, première fois ou poison des sondes suivantes) —
    /// `Function not found` aurait rendu `Ok(Err)`, jamais paniqué.
    fn assert_workload_constructors_resolve(engine: &mut Engine) {
        for ctor in [
            r#"get_deployment("app","web")"#,
            r#"get_deamonset("app","d")"#,
            r#"get_statefulset("app","db")"#,
            r#"get_job("app","j1")"#,
        ] {
            let outcome =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| engine.eval::<Dynamic>(ctor)));
            match outcome {
                Err(_) => {}
                Ok(r) => panic!("{ctor} devait paniquer au pont sous current_thread, rendu : {r:?}"),
            }
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn the_three_registers_lock_the_script_surface() {
        let unresolved = K8sGeneric {
            api: None,
            ns: None,
            scope: Scope::Cluster,
            kind: String::new(),
            ctx: Context::Global,
        };
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        let mut scope = rhai::Scope::new();
        scope.push("g", unresolved.clone());
        // méthodes présentes : l'usage du non-résolu répond « Unsupported method »
        // (jamais atteint pour un nom absent, qui répond « Function not found »).
        for (script, want) in [
            (r#"g.get("x")"#, "Unsupported method"),
            (r#"g.get_meta("x")"#, "Unsupported method"),
            (r#"g.get_obj("x")"#, "Unsupported method"),
            (r"g.list()", "Unsupported method"),
            (r#"g.list("app=web")"#, "Unsupported method"),
            (r"g.list_meta()", "Unsupported method"),
            (r#"g.delete("x")"#, "Unsupported method"),
            (
                r#"g.create(#{ apiVersion: "v1", kind: "ConfigMap" })"#,
                "Unsupported method",
            ),
            (
                r#"g.replace("x", #{ apiVersion: "v1", kind: "ConfigMap" })"#,
                "Unsupported method",
            ),
            (r#"g.patch("x", #{ a: 1 })"#, "Unsupported method"),
            (r#"g.apply("x", #{ a: 1 })"#, "Unsupported method"),
            (r#"k8s_resource("pods")"#, "requires a multi-thread tokio runtime"),
        ] {
            let err = engine
                .eval_with_scope::<Dynamic>(&mut scope, script)
                .expect_err(&format!("{script} doit rendre une erreur"));
            assert!(
                err.to_string().contains(want),
                "« {want} » attendu pour {script}, obtenu : {err}"
            );
        }
        assert!(
            !engine
                .eval_with_scope::<bool>(&mut scope, "g.exist()")
                .expect("exist ne rate jamais sur un non-résolu"),
            "exist non résolu : faux, présent au registre"
        );
        // `update_k8s_crd_cache` présent et branché sur l'update_cache réel : sous
        // current_thread il joue la voie douce (warn du pont), sans panic ni CACHE.
        // Harnais partagé `crate::test_capture` (`src/test_capture.sdd`) : capture confinée
        // au fil courant, assertions inchangées.
        let ((), events) = crate::test_capture::capture_events(|| {
            engine
                .eval_with_scope::<()>(&mut scope, "update_k8s_crd_cache();")
                .expect("update_k8s_crd_cache est enregistré : le script passe");
        });
        let warns = crate::test_capture::messages(&events);
        assert!(
            warns
                .iter()
                .any(|w| w.contains("E_DISCOVERY_WARN: update_k8s_crd_cache")),
            "le warn prouve la présence ET le branchement réel : {warns:?}"
        );
        // Fusion en `k8s` (décision du 2026-11-06) : il n'existe plus de registre generic seul,
        // les absences de la surface se vérifient sur le registre unique. `is_condition` n'est
        // dans aucun registre.
        expect_function_not_found(
            engine.eval_with_scope::<Dynamic>(&mut scope, r#"is_condition("Ready")"#),
            r#"is_condition("Ready")"#,
        );
        // registre raw : seul le RENOMMÉ `get_cluster_version` est en script,
        // l'ancien nom n'existe pas (négatif sans moteur plein ; le positif par
        // appel joue `raw_get_cluster_version_script_face`, test séparé sans
        // runtime ambiant — le multi-thread dédié de `Client::new` ne se construit
        // pas sous un `current_thread`).
        let mut raw_engine = Engine::new();
        k8s_rhai_register(&mut raw_engine);
        // aucun alias de l'ancien nom en script
        expect_function_not_found(
            raw_engine.eval::<Dynamic>(r"get_api_version()"),
            "get_api_version",
        );
        // registre workload : les quatre constructeurs (typo `get_deamonset` incluse)
        // — sous current_thread sans provider, ils ENTRENT dans la fonction (leur
        // panique contractée de pont prouve la résolution du nom).
        set_get_client(Box::new(|| unreachable!("la fabrique ne doit jamais être jouée")));
        let mut wl_engine = Engine::new();
        k8s_rhai_register(&mut wl_engine);
        assert_workload_constructors_resolve(&mut wl_engine);
        // `is_condition` JAMAIS en script
        expect_function_not_found(
            wl_engine.eval::<Dynamic>(r#"is_condition("Ready")"#),
            "is_condition",
        );
        // cumulable : generic + raw + workload sur un même moteur.
        let mut all = Engine::new();
        k8s_rhai_register(&mut all);
        k8s_rhai_register(&mut all);
        k8s_rhai_register(&mut all);
        let mut all_scope = rhai::Scope::new();
        all_scope.push("g", unresolved);
        assert!(
            all.eval_with_scope::<Dynamic>(&mut all_scope, r"g.list()")
                .expect_err("le cumul garde le generic")
                .to_string()
                .contains("Unsupported method")
        );
    }

    // ════════════════════════════════════════════════════════════════════════════
    // Tâche « Jumeau module et documentation » (issues #19 et #20) — Scenarios
    // « k8s_module / k8s_module / k8s_module équivaut à
    // <enregistreur> » et « fonctions documentées sous metadata (k8s) ». Le motif est
    // celui du pilote de ./engine.rs : une seule liste par groupe appliquée soit à
    // l'engine (enregistreur, fonctions en espace de noms global, jamais dans un module
    // global intermédiaire — `gen_fn_signatures` les voit comme avant), soit au jumeau
    // module, enregistré par `rhai::Engine::register_static_module` sous `m`.
    // Particularité k8s, vérifiée par sonde avant d'écrire (aucun écart à remonter) :
    // les quatre familles s'expriment dans un Module — TYPE par
    // `rhai::Module::set_custom_type` (précédent chrono/semver/hashes/oci), ACCESSEURS
    // par `rhai::FuncRegistration::new_getter` (le `register_get` des macros, même nom
    // interne `get$…`), méthodes et constructeurs par le `FuncRegistration` du motif
    // sous l'espace de noms global. La face qualifiée des constructeurs qui touchent
    // `CLIENT`/`CACHE` (workloads, `new_k8s_raw`) n'est pas rejouable sans cluster —
    // verrouillée par l'égalité des ensembles de noms ; les faces rejouées sont celles
    // que les Scenario de cette spec jouent déjà sans cluster (handle fantôme
    // non-résolu, `current_thread`, mocks `tower-test`, objets typés construits en
    // process).
    // ════════════════════════════════════════════════════════════════════════════

    /// Les 24 noms de fonctions (getters sous leur nom interne `get$…`) que
    /// `k8s_rhai_register` ajoute à la baseline — surface du `Must` de k8s.sdd.
    const K8SGENERIC_FNS: [&str; 24] = [
        "k8s_resource",
        "list",
        "list_meta",
        "get",
        "get_meta",
        "get_obj",
        "delete",
        "create",
        "replace",
        "patch",
        "apply",
        "exist",
        "update_k8s_crd_cache",
        "wait_condition",
        "wait_status",
        "wait_status_prop",
        "wait_status_string",
        "wait_for",
        "wait_deleted",
        "get$data",
        "get$kind",
        "get$original_kind",
        "get$metadata",
        "get$scope",
    ];

    /// Les 4 noms du registre raw, dont le RENOMMÉ `get_cluster_version` (k8s.sdd `Must`).
    const K8SRAW_FNS: [&str; 4] = [
        "new_k8s_raw",
        "get_url",
        "get_cluster_version",
        "get_api_resources",
    ];

    /// Les 9 noms du registre workload (getters `get$…` dédupliqués entre les quatre
    /// types), typo `get_deamonset` incluse (verrouillée).
    const K8SWORKLOAD_FNS: [&str; 9] = [
        "get_deployment",
        "get_deamonset",
        "get_statefulset",
        "get_job",
        "wait_available",
        "wait_done",
        "get$metadata",
        "get$spec",
        "get$status",
    ];

    /// Engine vierge portant le jumeau module enregistré par
    /// `rhai::Engine::register_static_module` sous le nom `m` (face qualifiée du Scenario).
    fn engine_with_module(module: rhai::Module) -> Engine {
        let mut engine = Engine::new();
        engine.register_static_module("m", module.into());
        engine
    }

    /// Introspection de l'engine : noms de fonctions enregistrés sur lui, hors packages
    /// standard de `@rhai` (`collect_fn_metadata`, feature `internals` toujours activée).
    fn registered_names(engine: &Engine) -> std::collections::BTreeSet<String> {
        engine
            .collect_fn_metadata(None, |f| Some(f.metadata.name.to_string()), false)
            .into_iter()
            .collect()
    }

    fn set_of(noms: &[&str]) -> std::collections::BTreeSet<String> {
        noms.iter().map(|nom| (*nom).to_string()).collect()
    }

    /// Noms qu'un jumeau module ajoute à un `Engine::new` par `register_static_module`
    /// sous `m` (diff sur la baseline, préfixe `m::` retiré s'il est porté par le nom).
    fn names_added_by_module(module: rhai::Module) -> std::collections::BTreeSet<String> {
        let apres = registered_names(&engine_with_module(module));
        let avant = registered_names(&Engine::new());
        apres
            .difference(&avant)
            .map(|nom| {
                let s = nom.as_str();
                s.strip_prefix("m::").unwrap_or(s).to_string()
            })
            .collect()
    }

    /// Noms que l'enregistreur ajoute à un `Engine::new` par rapport à sa baseline.
    fn names_added_by(register: impl Fn(&mut Engine)) -> std::collections::BTreeSet<String> {
        let mut engine = Engine::new();
        register(&mut engine);
        let apres = registered_names(&engine);
        let avant = registered_names(&Engine::new());
        apres.difference(&avant).cloned().collect()
    }

    /// Comparaison d'un même script joué sur deux engines : mêmes valeurs rendues ; sur
    /// échec, le même noyau de message porté des deux côtés (l'enveloppe d'appel
    /// qualifié vs nu appartient à `@rhai`, non contractée — voix du pilote).
    /// Nom du jumeau d'une fonction de `k8s` : les libres sont courtes, les autres inchangées.
    fn nom_jumeau(nom: &str) -> &str {
        match nom {
            "k8s_resource" => "resource",
            "update_k8s_crd_cache" => "update_crd_cache",
            "new_k8s_raw" => "new_raw",
            autre => autre,
        }
    }

    /// Noms attendus du jumeau pour un groupe de l'enregistreur (libres courtes).
    fn noms_jumeau(noms: &[&str]) -> std::collections::BTreeSet<String> {
        noms.iter().map(|nom| nom_jumeau(nom).to_string()).collect()
    }

    /// Vrai pour un script qui appelle nu une libre de `k8s` (qualifiée seulement dans le jumeau).
    fn libre_nue_du_jumeau(script: &str) -> bool {
        const LIBRES: [&str; 7] = [
            "k8s_resource(",
            "update_k8s_crd_cache(",
            "new_k8s_raw(",
            "get_deployment(",
            "get_deamonset(",
            "get_statefulset(",
            "get_job(",
        ];
        LIBRES.iter().any(|nom| script.contains(nom))
    }

    fn comparer_resultats(
        origine: &str,
        marqueur: Option<&str>,
        a: crate::RhaiRes<rhai::Dynamic>,
        b: crate::RhaiRes<rhai::Dynamic>,
    ) {
        match (a, b) {
            (Ok(x), Ok(y)) => assert_eq!(
                x.to_string(),
                y.to_string(),
                "valeur divergente pour « {origine} »"
            ),
            (Err(e), Err(f)) => {
                let marqueur = marqueur.expect("jeu de test : les échecs portent un noyau de message");
                assert!(
                    e.to_string().contains(marqueur),
                    "l'erreur de « {origine} » doit porter « {marqueur} », obtenu : {e}"
                );
                assert!(
                    f.to_string().contains(marqueur),
                    "l'erreur jumelle de « {origine} » doit porter « {marqueur} », obtenu : {f}"
                );
            }
            (a, b) => panic!("divergence succès/échec pour « {origine} » : {a:?} vs {b:?}"),
        }
    }

    /// Handle fantôme non-résolu (`api: None`) : les méthodes rendent
    /// `Error::UnsupportedMethod` SANS appel API, `exist` rend faux, `scope`
    /// rend la chaîne — les faces rejouables du Scenario sans cluster.
    fn ghost_generic() -> K8sGeneric {
        K8sGeneric {
            api: None,
            ns: None,
            scope: Scope::Cluster,
            kind: "ghost".to_string(),
            ctx: Context::Global,
        }
    }

    fn ghost_scope() -> rhai::Scope<'static> {
        let mut s = rhai::Scope::new();
        s.push("h", ghost_generic());
        s
    }

    /// Scenario « `k8s_module` équivaut à `k8s_rhai_register` ». Sous
    /// `current_thread` : le pont des constructeurs `k8s_resource` rend l'`Error::Other`
    /// de ./rt.sdd SANS toucher les `LazyLock` (même voie que le verrou
    /// `k8s_resource_constructors_render_bridge_error_not_panic_on_current_thread`), et
    /// `update_k8s_crd_cache` trace son warn de pont sans panic (verrou `warn_tests`).
    #[tokio::test(flavor = "current_thread")]
    async fn test_k8sgeneric_module_equivalent_a_k8sgeneric_rhai_register() {
        // `k8s_rhai_register` enregistre les trois groupes : celui-ci doit y être au complet,
        // et son jumeau doit en poser les noms (libres courtes, cf. table « Noms courts »).
        assert!(
            set_of(&K8SGENERIC_FNS).is_subset(&names_added_by(k8s_rhai_register)),
            "l'enregistreur porte les noms du groupe"
        );
        assert!(
            noms_jumeau(&K8SGENERIC_FNS).is_subset(&names_added_by_module(k8s_module())),
            "le jumeau pose les noms du groupe (libres courtes)"
        );

        let mut enregistreur = Engine::new();
        k8s_rhai_register(&mut enregistreur);
        let par_module = engine_with_module(k8s_module());
        // (script nu, script qualifié sous `m` ou None pour les accesseurs — le nom
        // interne `get$…` d'un accesseur n'est pas un identifiant de script ; la face
        // qualifiée des accesseurs est couverte par l'égalité des ensembles de noms),
        // noyau d'erreur le cas échéant.
        let appels: Vec<(String, Option<String>, Option<&'static str>)> = vec![
            // Scenario « pont du résolveur » : les trois arités de `k8s_resource`, en
            // nu ET qualifié — mêmes erreurs du pont.
            (
                r#"k8s_resource("pods")"#.into(),
                Some(r#"m::resource("pods")"#.into()),
                Some("requires a multi-thread tokio runtime"),
            ),
            (
                r#"k8s_resource("pods", "app")"#.into(),
                Some(r#"m::resource("pods", "app")"#.into()),
                Some("requires a multi-thread tokio runtime"),
            ),
            (
                r#"k8s_resource("apps/v1", "deployments", "app")"#.into(),
                Some(r#"m::resource("apps/v1", "deployments", "app")"#.into()),
                Some("requires a multi-thread tokio runtime"),
            ),
            // `update_k8s_crd_cache` : unité des deux côtés (warn de pont sous
            // `current_thread`, jamais de panic — verrou existant).
            (
                "update_k8s_crd_cache()".into(),
                Some("m::update_crd_cache()".into()),
                None,
            ),
            // Handle fantôme : `exist` faux (ouï-dire du cache, jamais d'erreur),
            // `scope` la chaîne du scope, méthodes en `Unsupported method`.
            ("h.exist()".into(), Some("m::exist(h)".into()), None),
            ("h.scope".into(), None, None),
            (
                "h.list()".into(),
                Some("m::list(h)".into()),
                Some("Unsupported method"),
            ),
            (
                "h.get(\"x\")".into(),
                Some("m::get(h, \"x\")".into()),
                Some("Unsupported method"),
            ),
            (
                "h.get_obj(\"x\")".into(),
                Some("m::get_obj(h, \"x\")".into()),
                Some("Unsupported method"),
            ),
            (
                "h.create(#{ kind: \"ConfigMap\" })".into(),
                Some("m::create(h, #{ kind: \"ConfigMap\" })".into()),
                Some("Unsupported method"),
            ),
            // Les trois types du registre portent leur nom des deux voies
            // (`register_type_with_name` vs `set_custom_type`, consultés par `type_of`) ;
            // le getter `data` de `DynamicObject` est joué nu sous les deux faces.
            ("type_of(h)".into(), Some("type_of(h)".into()), None),
        ];
        for (nu, qualifie, marqueur) in appels {
            let rn = enregistreur.eval_with_scope::<Dynamic>(&mut ghost_scope(), &nu);
            let rm = par_module.eval_with_scope::<Dynamic>(&mut ghost_scope(), &nu);
            if libre_nue_du_jumeau(&nu) {
                assert!(
                    rm.is_err_and(|e| e.to_string().contains("Function not found")),
                    "libre nue inconnue du jumeau attendue : {nu}"
                );
            } else {
                comparer_resultats(&nu, marqueur, rn, rm);
            }
            if let Some(q) = &qualifie {
                let rn = enregistreur.eval_with_scope::<Dynamic>(&mut ghost_scope(), &nu);
                let rq = par_module.eval_with_scope::<Dynamic>(&mut ghost_scope(), q);
                comparer_resultats(q, marqueur, rn, rq);
            }
        }
        // Accesseurs nus : le getter `scope` est résolu À TRAVERS le module statique
        // (précédent probes de la tâche) — la propriété seule, sans équivalent qualifié
        // scriptable, est la face portable des accesseurs.
        let prop_reg = enregistreur.eval_with_scope::<Dynamic>(&mut ghost_scope(), "h.scope");
        let prop_mod = par_module.eval_with_scope::<Dynamic>(&mut ghost_scope(), "h.scope");
        comparer_resultats("h.scope (double face)", None, prop_reg, prop_mod);
    }

    /// Scenario « `k8s_module` équivaut à `k8s_rhai_register` ». Le handle est un
    /// `K8sRaw` sur faux API server `tower-test` (patron `mocked_raw`) ; `type_of` est
    // jouable sans appel, `get_cluster_version` sert quatre requêtes (nu ×2 de
    // l'enregistreur, nu et qualifié du jumeau). La face qualifiée de `new_k8s_raw`
    /// touche `RAW_CLIENT` (panique contractuelle sans câblage) — hors jeu, verrouillée
    /// par l'égalité des noms.
    #[test]
    fn test_k8sraw_module_equivalent_a_k8sraw_rhai_register() {
        // `k8s_rhai_register` enregistre les trois groupes : celui-ci doit y être au complet,
        // et son jumeau doit en poser les noms (libres courtes, cf. table « Noms courts »).
        assert!(
            set_of(&K8SRAW_FNS).is_subset(&names_added_by(k8s_rhai_register)),
            "l'enregistreur porte les noms du groupe"
        );
        assert!(
            noms_jumeau(&K8SRAW_FNS).is_subset(&names_added_by_module(k8s_module())),
            "le jumeau pose les noms du groupe (libres courtes)"
        );

        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let (raw, handle) = server_rt.block_on(async { mocked_raw() });
        let responder = server_rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            for _ in 0..4 {
                let (_req, send) = handle.next_request().await.expect("service not called");
                send.send_response(
                    http::Response::builder()
                        .status(200)
                        .header("Content-Type", "application/json")
                        .body(Body::from(
                            br#"{"major":"1","minor":"31","gitVersion":"v1.31.0"}"#.to_vec(),
                        ))
                        .unwrap(),
                );
            }
        });
        let mut enregistreur = Engine::new();
        k8s_rhai_register(&mut enregistreur);
        let par_module = engine_with_module(k8s_module());
        let raw_scope = || {
            let mut s = rhai::Scope::new();
            s.push("r", raw.clone());
            s
        };
        let appels: Vec<(String, Option<String>, Option<&'static str>)> = vec![
            // Scenario « K8sRaw passe l'URL verbatim… » — le RENOMMÉ `get_cluster_version`
            // sert le corps JSON `/version` des trois faces.
            (
                "r.get_cluster_version()".into(),
                Some("m::get_cluster_version(r)".into()),
                None,
            ),
            // Entrée de TYPE portable (`type_of`, aucun appel API).
            ("type_of(r)".into(), None, None),
        ];
        for (nu, qualifie, marqueur) in appels {
            let rn = enregistreur.eval_with_scope::<Dynamic>(&mut raw_scope(), &nu);
            let rm = par_module.eval_with_scope::<Dynamic>(&mut raw_scope(), &nu);
            if libre_nue_du_jumeau(&nu) {
                assert!(
                    rm.is_err_and(|e| e.to_string().contains("Function not found")),
                    "libre nue inconnue du jumeau attendue : {nu}"
                );
            } else {
                comparer_resultats(&nu, marqueur, rn, rm);
            }
            if let Some(q) = &qualifie {
                let rn = enregistreur.eval_with_scope::<Dynamic>(&mut raw_scope(), &nu);
                let rq = par_module.eval_with_scope::<Dynamic>(&mut raw_scope(), q);
                comparer_resultats(q, marqueur, rn, rq);
            }
        }
        // Verrous de valeur : `type_of(r)` rend « K8sRaw » des deux faces.
        assert_eq!(
            enregistreur
                .eval_with_scope::<String>(&mut raw_scope(), "type_of(r)")
                .unwrap(),
            "K8sRaw"
        );
        assert_eq!(
            par_module
                .eval_with_scope::<String>(&mut raw_scope(), "type_of(r)")
                .unwrap(),
            "K8sRaw"
        );
        responder.abort();
        drop(raw);
        server_rt.shutdown_background();
    }

    /// Les quatre handles typés construits EN PROCESS (client `tower-test` posé sur un
    /// runtime dédié, objets `k8s_openapi` par défaut portant seul leur `metadata.name`).
    fn typed_workload_handles() -> (
        tokio::runtime::Runtime,
        K8sDeploy,
        K8sDaemonSet,
        K8sStatefulSet,
        K8sJob,
    ) {
        let server_rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let client = server_rt.block_on(async {
            let (mock_service, _handle) =
                tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            kube::Client::new(mock_service, "ns")
        });
        let meta = |name: &str| k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta {
            name: Some(name.to_string()),
            ..Default::default()
        };
        (
            server_rt,
            K8sDeploy {
                api: Api::namespaced(client.clone(), "app"),
                obj: k8s_openapi::api::apps::v1::Deployment {
                    metadata: meta("d"),
                    ..Default::default()
                },
            },
            K8sDaemonSet {
                api: Api::namespaced(client.clone(), "app"),
                obj: k8s_openapi::api::apps::v1::DaemonSet {
                    metadata: meta("ds"),
                    ..Default::default()
                },
            },
            K8sStatefulSet {
                api: Api::namespaced(client.clone(), "app"),
                obj: k8s_openapi::api::apps::v1::StatefulSet {
                    metadata: meta("sts"),
                    ..Default::default()
                },
            },
            K8sJob {
                api: Api::namespaced(client, "app"),
                obj: k8s_openapi::api::batch::v1::Job {
                    metadata: meta("j"),
                    ..Default::default()
                },
            },
        )
    }

    /// Scenario « `k8s_module` équivaut à `k8s_rhai_register` ». Les
    /// quatre handles typés sont construits EN PROCESS (champs pubs, objet
    /// `k8s_openapi` par défaut) : les getters `metadata`/`spec`/`status` et `type_of`
    /// sont jouables sans cluster. Les constructeurs (`get_deployment`… et leurs faces
    /// qualifiées) touchent `CLIENT` — panique contractuelle sans câblage, hors jeu,
    /// verrouillés par l'égalité des ensembles de noms ; `wait_available`/`wait_done`
    /// exigent un watch et voyagent dans les verrous `tower-test` existants.
    #[test]
    fn test_k8sworkload_module_equivalent_a_k8sworkload_rhai_register() {
        // `k8s_rhai_register` enregistre les trois groupes : celui-ci doit y être au complet,
        // et son jumeau doit en poser les noms (libres courtes, cf. table « Noms courts »).
        assert!(
            set_of(&K8SWORKLOAD_FNS).is_subset(&names_added_by(k8s_rhai_register)),
            "l'enregistreur porte les noms du groupe"
        );
        assert!(
            noms_jumeau(&K8SWORKLOAD_FNS).is_subset(&names_added_by_module(k8s_module())),
            "le jumeau pose les noms du groupe (libres courtes)"
        );

        let (_server_rt, deploy, daemon, sts, job) = typed_workload_handles();
        let typed_scope = || {
            let mut s = rhai::Scope::new();
            s.push("d", deploy.clone());
            s.push("ds", daemon.clone());
            s.push("sts", sts.clone());
            s.push("j", job.clone());
            s
        };
        let mut enregistreur = Engine::new();
        k8s_rhai_register(&mut enregistreur);
        let par_module = engine_with_module(k8s_module());
        let appels: Vec<(String, Option<String>, Option<&'static str>)> = vec![
            // Entrées de TYPE des quatre types (verrou de portabilité en Module).
            ("type_of(d)".into(), None, None),
            ("type_of(ds)".into(), None, None),
            ("type_of(sts)".into(), None, None),
            ("type_of(j)".into(), None, None),
            // Scenario « workloads — … spec/status absents UNIT » : getters `metadata`
            // (map avec le nom), `spec`/`status` absents → @rhai::Dynamic::UNIT — nu des
            // deux faces, la propriété passant par le module statique du jumeau.
            ("d.metadata.name".into(), None, None),
            ("ds.metadata.name".into(), None, None),
            ("sts.metadata.name".into(), None, None),
            ("j.metadata.name".into(), None, None),
            ("d.status".into(), None, None),
            ("j.spec".into(), None, None),
        ];
        for (nu, qualifie, marqueur) in appels {
            let rn = enregistreur.eval_with_scope::<Dynamic>(&mut typed_scope(), &nu);
            let rm = par_module.eval_with_scope::<Dynamic>(&mut typed_scope(), &nu);
            if libre_nue_du_jumeau(&nu) {
                assert!(
                    rm.is_err_and(|e| e.to_string().contains("Function not found")),
                    "libre nue inconnue du jumeau attendue : {nu}"
                );
            } else {
                comparer_resultats(&nu, marqueur, rn, rm);
            }
            if let Some(q) = &qualifie {
                let rn = enregistreur.eval_with_scope::<Dynamic>(&mut typed_scope(), &nu);
                let rq = par_module.eval_with_scope::<Dynamic>(&mut typed_scope(), q);
                comparer_resultats(q, marqueur, rn, rq);
            }
        }
        // Verrous de valeur (les mêmes sous `metadata` ou sans — la parité de face) :
        // les quatre `type_of` nommés, `d.metadata.name` = « d ».
        assert_eq!(
            enregistreur
                .eval_with_scope::<String>(
                    &mut typed_scope(),
                    r#"type_of(d) + "," + type_of(ds) + "," + type_of(sts) + "," + type_of(j)"#
                )
                .unwrap(),
            "K8sDeploy,K8sDaemonSet,K8sStatefulSet,K8sJob"
        );
        assert_eq!(
            par_module
                .eval_with_scope::<String>(
                    &mut typed_scope(),
                    r#"type_of(d) + "," + type_of(ds) + "," + type_of(sts) + "," + type_of(j)"#
                )
                .unwrap(),
            "K8sDeploy,K8sDaemonSet,K8sStatefulSet,K8sJob"
        );
        assert_eq!(
            par_module
                .eval_with_scope::<String>(&mut typed_scope(), "d.metadata.name")
                .unwrap(),
            "d"
        );
    }

    /// Scenario « <jumeau> équivaut à <enregistreur> », dernier `And` des trois (porte
    /// `metadata`) : sur l'engine de l'enregistreur, `rhai::Engine::gen_fn_signatures`
    /// sans les paquets liste les fonctions DIRECTEMENT — l'enregistreur n'a pas
    /// déplacé ses fonctions dans un module global (c'est explicitement pourquoi il
    /// n'emprunte pas le jumeau).
    #[cfg(feature = "metadata")]
    #[test]
    fn test_k8s_enregistreurs_fonctions_directement_sur_l_engine() {
        type Groupe = (&'static str, fn(&mut Engine), &'static [&'static str]);
        let groupes: [Groupe; 3] = [
            ("generic", k8s_rhai_register, &K8SGENERIC_FNS),
            ("raw", k8s_rhai_register, &K8SRAW_FNS),
            ("workload", k8s_rhai_register, &K8SWORKLOAD_FNS),
        ];
        for (groupe, register, noms) in groupes {
            let mut engine = Engine::new();
            register(&mut engine);
            let signatures = engine.gen_fn_signatures(false);
            for nom in noms {
                assert!(
                    signatures.iter().any(|s| s.starts_with(&format!("{nom}("))),
                    "{groupe} : {nom} doit être une fonction directe de l'engine, signatures : {signatures:?}"
                );
            }
            assert!(
                !signatures.iter().any(|s| s.contains("m::")),
                "l'enregistreur ne déplace rien dans un module"
            );
        }
    }

    /// Scenario « fonctions documentées sous metadata (k8s) » : sous `metadata`,
    /// chaque fonction des trois enregistreurs porte un commentaire non vide et, quand
    /// elle a des paramètres, leurs NOMS (`gen_fn_signatures`, `collect_fn_metadata`) —
    /// getters `get$…` inclus (posés par `rhai::FuncRegistration::new_getter`).
    #[cfg(feature = "metadata")]
    #[test]
    fn test_k8s_fonctions_documentees_sous_metadata() {
        let zero_arg = ["update_k8s_crd_cache", "new_k8s_raw"];
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        k8s_rhai_register(&mut engine);
        k8s_rhai_register(&mut engine);
        let documentees: Vec<(String, usize, usize)> = engine.collect_fn_metadata(
            None,
            |f| {
                Some((
                    f.metadata.name.to_string(),
                    f.metadata.params_info.len(),
                    f.metadata.comments.len(),
                ))
            },
            false,
        );
        for nom in K8SGENERIC_FNS
            .into_iter()
            .chain(K8SRAW_FNS)
            .chain(K8SWORKLOAD_FNS)
        {
            let (name, params, commentaires) = documentees
                .iter()
                .find(|(n, _, _)| n == nom)
                .unwrap_or_else(|| panic!("{nom} absente des métadonnées de l'engine"));
            let _ = name;
            assert!(
                *commentaires > 0,
                "{nom} doit porter un commentaire non vide sous `metadata`"
            );
            if !zero_arg.contains(&nom) {
                assert!(
                    *params > 0,
                    "{nom} doit porter les noms de ses paramètres sous `metadata`"
                );
            }
        }
        // Des signatures nomment leurs paramètres (plus de `(_` réduit aux types).
        let signatures = engine.gen_fn_signatures(false);
        for (nom, param) in [
            ("k8s_resource", "api_version"),
            ("list", "labels"),
            ("get", "name"),
            ("create", "data"),
            ("wait_condition", "condition"),
            ("wait_status_string", "value"),
            ("get_url", "url"),
            ("get_deployment", "namespace"),
            ("get_deamonset", "name"),
        ] {
            let signature = signatures
                .iter()
                .find(|s| s.starts_with(&format!("{nom}(")) && s.contains(param))
                .unwrap_or_else(|| panic!("une signature de {nom} doit nommer « {param} » : {signatures:?}"));
            assert!(
                !signature.contains("(_"),
                "la signature de {nom} ne réduit pas le paramètre à un underscore : {signature}"
            );
        }
    }

    /// Scenario « fonctions documentées sous metadata (k8s) », face « sans la feature,
    /// les mêmes tests de comportement passent sans différence » : valeurs verrouillées
    /// des faces jouables (enregistreur nu, jumeau nu, jumeau qualifié), en l'absence
    /// de toute métadonnée.
    #[cfg(not(feature = "metadata"))]
    #[test]
    fn test_k8s_parity_sans_metadata() {
        let mut enregistreur = Engine::new();
        k8s_rhai_register(&mut enregistreur);
        let par_module = engine_with_module(k8s_module());
        assert_eq!(
            names_added_by_module(k8s_module()),
            names_added_by(k8s_rhai_register)
                .iter()
                .map(|nom| nom_jumeau(nom).to_string())
                .collect(),
            "sans `metadata`, le jumeau pose les noms courts des libres, mêmes méthodes"
        );
        for (engine, script) in [
            (&enregistreur, "h.scope"),
            (&par_module, "h.scope"),
            (&par_module, "m::exist(h)"),
        ] {
            let rendu = engine
                .eval_with_scope::<Dynamic>(&mut ghost_scope(), script)
                .unwrap_or_else(|e| panic!("{script} doit rendre : {e}"));
            let _ = engine;
            let _ = rendu;
        }
        assert_eq!(
            enregistreur
                .eval_with_scope::<String>(&mut ghost_scope(), "h.scope")
                .unwrap(),
            "cluster"
        );
        assert_eq!(
            par_module
                .eval_with_scope::<String>(&mut ghost_scope(), "h.scope")
                .unwrap(),
            "cluster"
        );
        assert!(
            !par_module
                .eval_with_scope::<Dynamic>(&mut ghost_scope(), "m::exist(h)")
                .unwrap()
                .as_bool()
                .unwrap(),
            "handle non résolu : exist faux des deux faces"
        );
    }

    // ══ Scenario « instance » (k8s.sdd issue #79) ════════════════════════════
    // Le contexte d'instance voyage dans le module qu'il enregistre. Trois des
    // quatre Scenario exigent un état global frais (AUCUN provider posé, ou des
    // providers posés mais à ne jamais hériter) : le patron des fils ci-dessus
    // (`spawn_k8s_child`, marqueur + `current_exe` + `--exact`). Le quatrième
    // (« même surface ») est rejouable en process : l'enregistrement seul n'appelle
    // rien.

    /// Faux API server d'instance : sert la liste de groupes `/apis`
    /// (`groups_json`), le cœur `/api` + `/api/v1` (pods namespacés), le listage
    /// `APIService` (vide — aucune exclusion), le create (POST sur pods → `p1`), le
    /// get (`p1`), `/version` et les GET de workloads par nom
    /// (deployments/daemonsets/statefulsets/jobs), et note chaque requête
    /// `METHODE chemin` dans `seen`. La CRD `acme.io/v1` (`Pod`/`pods`) n'est servie
    /// que si `acme` : les deux serveurs du Scenario « deux clients » diffèrent sur
    /// ce point.
    fn spawn_instance_api(
        rt: &tokio::runtime::Runtime,
        handle: tower_test::mock::Handle<http::Request<Body>, http::Response<Body>>,
        groups_json: &'static str,
        acme: bool,
        seen: Seen,
    ) -> tokio::task::JoinHandle<()> {
        rt.spawn(async move {
            let mut handle = std::pin::pin!(handle);
            loop {
                let Some((req, send)) = handle.next_request().await else {
                    return;
                };
                let method = req.method().clone();
                let path = req.uri().path().to_string();
                let ctype = req
                    .headers()
                    .get(http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = req.into_body().collect_bytes().await.unwrap_or_default();
                let body_text = String::from_utf8_lossy(&body).into_owned();
                seen.lock().unwrap().extend(std::iter::once(format!(
                    "{method} {path}|{ctype}|{body_text}"
                )));
                let (status, body): (u16, String) = match (method.as_str(), path.as_str()) {
                    ("GET", "/apis/apiregistration.k8s.io/v1/apiservices") => (
                        200,
                        r#"{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIServiceList","metadata":{"resourceVersion":"1"},"items":[]}"#.to_string(),
                    ),
                    ("GET", "/apis") => (
                        200,
                        format!(
                            r#"{{"kind":"APIGroupList","apiVersion":"v1","groups":{groups_json}}}"#
                        ),
                    ),
                    ("GET", "/apis/acme.io/v1") if acme => (
                        200,
                        r#"{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"acme.io/v1","resources":[{"name":"pods","singularName":"","namespaced":true,"kind":"Pod","verbs":["get","list","create"]}]}"#.to_string(),
                    ),
                    ("GET", "/api") => (
                        200,
                        r#"{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[]}"#.to_string(),
                    ),
                    ("GET", "/api/v1") => (
                        200,
                        r#"{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":[{"name":"pods","singularName":"","namespaced":true,"kind":"Pod","verbs":["get","list","create"]}]}"#.to_string(),
                    ),
                    ("POST", p) if p.starts_with("/api/v1/namespaces/") && p.ends_with("/pods") => {
                        (200, pod_body("p1"))
                    }
                    ("GET", p) if p.ends_with("/pods/p1") => (200, pod_body("p1")),
                    ("GET", "/version") => (
                        200,
                        r#"{"major":"1","minor":"31","gitVersion":"v1.31.0"}"#.to_string(),
                    ),
                    ("GET", p) if p.contains("/deployments/") => {
                        (200, workload_body("apps/v1", "Deployment", p))
                    }
                    ("GET", p) if p.contains("/daemonsets/") => {
                        (200, workload_body("apps/v1", "DaemonSet", p))
                    }
                    ("GET", p) if p.contains("/statefulsets/") => {
                        (200, workload_body("apps/v1", "StatefulSet", p))
                    }
                    ("GET", p) if p.contains("/jobs/") => (200, workload_body("batch/v1", "Job", p)),
                    _ => (404, status_body(404, "Not Found")),
                };
                send.send_response(http_json(status, &body));
            }
        })
    }

    // Scenario « instance, deux clients ne se mélangent pas » : deux faux apiservers
    // aux discoveries différentes, un `K8sContext` sur chacun, SANS AUCUN provider
    // global — un repli sur les statiques ou providers paniquerait « k8s context not
    // initialized » : la réussite des scripts EST la preuve qu'aucun chemin n'a
    // touché le contexte global.
    #[test]
    fn instance_contexts_do_not_mix_clients_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_INSTANCE_TWO_CHILD";
        if std::env::var_os(MARKER).is_some() {
            assert!(!context_is_wired(), "processus frais : rien de câblé");
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let (svc_a, handle_a) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let (svc_b, handle_b) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let seen_a: Seen = Arc::default();
            let seen_b: Seen = Arc::default();
            let acme_groups = r#"[{"name":"acme.io","versions":[{"groupVersion":"acme.io/v1","version":"v1"}],"preferredVersion":{"groupVersion":"acme.io/v1","version":"v1"}}]"#;
            let resp_a = spawn_instance_api(&rt, handle_a, acme_groups, true, Arc::clone(&seen_a));
            let resp_b = spawn_instance_api(&rt, handle_b, "[]", false, Arc::clone(&seen_b));
            // Les clients sont bâtis sur le runtime dédié (le `tower::Buffer` de
            // `Client::new` se spawn à la construction).
            let client_a = rt.block_on(async { kube::Client::new(svc_a, "ns") });
            let client_b = rt.block_on(async { kube::Client::new(svc_b, "ns") });
            let ctx_a = K8sContext::new(client_a);
            let ctx_b = K8sContext::new(client_b);
            // Chaque module résout une ressource, la crée et la lit — sur un worker
            // (unique pont jouable sans cluster). Le nom relu traverse le script (l'indexation
            // Rust de `Dynamic` n'existe pas sans la feature rhai appropriée).
            rt.block_on(rt.spawn(async {
                let mut engine_a = Engine::new();
                engine_a.register_static_module("k8s", k8s_module_with(ctx_a).into());
                let name_a = engine_a
                    .eval::<String>(
                        r#"let g = k8s::resource("Pod", "app"); g.create(#{ apiVersion: "v1", kind: "Pod", metadata: #{ name: "p1" } }); g.get("p1").metadata.name"#,
                    )
                    .expect("le contexte A résout, crée et lit");
                assert_eq!(name_a, "p1", "A relit le pod qu'il a créé");
                // La CRD `acme.io/v1 Pod` n'est connue que de A : A la résout.
                assert!(
                    engine_a
                        .eval::<bool>(r#"k8s::resource("acme.io/v1", "Pod", "app").exist()"#)
                        .expect("résolution acme.io sous A"),
                    "A résout la CRD de sa propre discovery"
                );
                let mut engine_b = Engine::new();
                engine_b.register_static_module("k8s", k8s_module_with(ctx_b).into());
                let name_b = engine_b
                    .eval::<String>(
                        r#"let g = k8s::resource("Pod", "app"); g.create(#{ apiVersion: "v1", kind: "Pod", metadata: #{ name: "p1" } }); g.get("p1").metadata.name"#,
                    )
                    .expect("le contexte B résout, crée et lit");
                assert_eq!(name_b, "p1", "B relit le pod qu'il a créé");
                // …et B ne résout PAS la CRD de A : handle non résolu, `exist` faux
                // sans erreur (ouï-dire du cache de B seul).
                assert!(
                    !engine_b
                        .eval::<bool>(r#"k8s::resource("acme.io/v1", "Pod", "app").exist()"#)
                        .expect("résolution acme.io sous B"),
                    "B ne résout PAS la CRD connue de A seul"
                );
            }))
            .unwrap();
            resp_a.abort();
            resp_b.abort();
            drop(rt);
            let lines_a = seen_lines(&seen_a);
            let lines_b = seen_lines(&seen_b);
            // Chaque requête, discovery comprise, est partie vers son seul serveur
            // (lignes au format `METHODE chemin|Content-Type|corps`).
            assert!(
                lines_a.iter().any(|l| l.starts_with("GET /apis/acme.io/v1|")),
                "A a fait sa discovery (groupe acme.io) : {lines_a:?}"
            );
            assert!(
                !lines_b.iter().any(|l| l.starts_with("GET /apis/acme.io")),
                "B n'a JAMAIS touché le groupe de A : {lines_b:?}"
            );
            assert!(
                lines_a
                    .iter()
                    .any(|l| l.starts_with("POST /api/v1/namespaces/app/pods|")),
                "le create de A est allé à A : {lines_a:?}"
            );
            assert!(
                lines_b
                    .iter()
                    .any(|l| l.starts_with("POST /api/v1/namespaces/app/pods|")),
                "le create de B est allé à B : {lines_b:?}"
            );
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::instance_contexts_do_not_mix_clients_in_a_fresh_process",
        );
    }

    // Scenario « instance, ni labels ni owner hérités » : des providers globaux qui
    // rendent labels et owner sont posés, et un `K8sContext` nu n'en hérite de RIEN ;
    // le même contexte avec `with_labels` et `with_owner` porte exactement ceux-là.
    #[test]
    fn instance_context_inherits_no_labels_or_owner_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_INSTANCE_INHERIT_CHILD";
        if std::env::var_os(MARKER).is_some() {
            // Providers globaux posés (Given) : labels {app=web}, owner `owner-uid`
            // dans `owner-ns`. Le contexte d'instance ne doit jamais les lire.
            set_get_labels(Box::new(|| Some(json!({"app": "web"}))));
            set_get_owner(Box::new(|| {
                Some(
                    json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "uid": "owner-uid", "name": "owner"}),
                )
            }));
            set_get_owner_ns(Box::new(|| Some("owner-ns".to_string())));
            // Factory client qui paniquerait si lue : le contexte d'instance a le
            // sien, le provider global n'est jamais touché.
            set_get_client(Box::new(|| {
                unreachable!("le contexte d'instance ne lit jamais GET_CLIENT")
            }));
            crate::set_client_name(|| "child.example.com".to_string());
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let (svc, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let seen: Seen = Arc::default();
            let resp = spawn_instance_api(&rt, handle, "[]", false, Arc::clone(&seen));
            let client = rt.block_on(async { kube::Client::new(svc, "ns") });
            // Phase 1 — contexte nu : create DANS le namespace de l'owner
            // (`owner-ns`), celui où la règle d'owner s'appliquerait s'il était hérité.
            let ctx_nude = K8sContext::new(client.clone());
            rt.block_on(rt.spawn(async {
                let mut engine = Engine::new();
                engine.register_static_module("k8s", k8s_module_with(ctx_nude).into());
                let _ = engine
                    .eval::<Dynamic>(
                        r#"k8s::resource("Pod", "owner-ns").create(#{ apiVersion: "v1", kind: "Pod", metadata: #{ name: "p1" } })"#,
                    )
                    .expect("create dans owner-ns sous contexte nu");
            }))
            .unwrap();
            // Phase 2 — le même contexte avec `with_labels` et `with_owner`.
            let ctx_labeled = K8sContext::new(client)
                .with_labels(json!({"team": "infra"}))
                .with_owner(
                    json!({"apiVersion": "apps/v1", "kind": "ReplicaSet", "uid": "ctx-uid", "name": "ctx-owner"}),
                    "owner-ns",
                );
            rt.block_on(rt.spawn(async {
                let mut engine = Engine::new();
                engine.register_static_module("k8s", k8s_module_with(ctx_labeled).into());
                let _ = engine
                    .eval::<Dynamic>(
                        r#"k8s::resource("Pod", "owner-ns").create(#{ apiVersion: "v1", kind: "Pod", metadata: #{ name: "p1" } })"#,
                    )
                    .expect("create dans owner-ns sous contexte labelisé");
            }))
            .unwrap();
            resp.abort();
            drop(rt);
            // Les corps envoyés : ni labels ni ownerReferences sous contexte nu ;
            // exactement ceux posés sous contexte labelisé.
            let posts: Vec<String> = seen_lines(&seen)
                .into_iter()
                .filter(|l| l.starts_with("POST "))
                .collect();
            assert_eq!(posts.len(), 2, "deux creates attendus : {posts:?}");
            let body = |line: &String| -> serde_json::Value {
                serde_json::from_str(line.split('|').nth(2).expect("corps"))
                    .unwrap_or_else(|e| panic!("corps JSON de « {line} » : {e}"))
            };
            let nude = body(&posts[0]);
            assert!(
                nude["metadata"].get("labels").is_none(),
                "ni labels hérités : {nude}"
            );
            assert!(
                nude["metadata"].get("ownerReferences").is_none(),
                "ni ownerReferences hérités : {nude}"
            );
            let labeled = body(&posts[1]);
            assert_eq!(
                labeled["metadata"]["labels"],
                json!({"team": "infra"}),
                "exactement les labels posés : {labeled}"
            );
            assert_eq!(
                labeled["metadata"]["ownerReferences"],
                json!([{"apiVersion": "apps/v1", "kind": "ReplicaSet", "uid": "ctx-uid", "name": "ctx-owner"}]),
                "exactement l'owner posé : {labeled}"
            );
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::instance_context_inherits_no_labels_or_owner_in_a_fresh_process",
        );
    }

    // Scenario « instance, découverte en échec sans panique » : un faux apiserver
    // refuse la discovery puis l'accepte ; le premier appel `resource` est une
    // exception script, le second résout — rien n'est mémorisé, l'appel suivant
    // réessaie.
    #[test]
    fn instance_discovery_failure_is_an_error_not_a_panic_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_INSTANCE_DISCO_CHILD";
        if std::env::var_os(MARKER).is_some() {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let (svc, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            // `/apis` refuse (500) tant que le test n'a pas levé le drapeau :
            // l'échec puis l'acceptation du second appel sont déterministes.
            let accept = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let resp = {
                let accept = Arc::clone(&accept);
                let hits = Arc::clone(&hits);
                rt.spawn(async move {
                    let mut handle = std::pin::pin!(handle);
                    loop {
                        let Some((req, send)) = handle.next_request().await else {
                            return;
                        };
                        let path = req.uri().path().to_string();
                        let (status, body): (u16, String) = match path.as_str() {
                            "/apis" => {
                                hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                if accept.load(std::sync::atomic::Ordering::Relaxed) {
                                    (
                                        200,
                                        r#"{"kind":"APIGroupList","apiVersion":"v1","groups":[]}"#
                                            .to_string(),
                                    )
                                } else {
                                    (500, status_body(500, "InternalFailure"))
                                }
                            }
                            "/apis/apiregistration.k8s.io/v1/apiservices" => (
                                200,
                                r#"{"apiVersion":"apiregistration.k8s.io/v1","kind":"APIServiceList","metadata":{"resourceVersion":"1"},"items":[]}"#.to_string(),
                            ),
                            "/api" => (
                                200,
                                r#"{"kind":"APIVersions","versions":["v1"],"serverAddressByClientCIDRs":[]}"#.to_string(),
                            ),
                            "/api/v1" => (
                                200,
                                r#"{"kind":"APIResourceList","apiVersion":"v1","groupVersion":"v1","resources":[{"name":"pods","singularName":"","namespaced":true,"kind":"Pod","verbs":["get","list"]}]}"#.to_string(),
                            ),
                            _ => (
                                200,
                                r#"{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":"9"},"items":[]}"#.to_string(),
                            ),
                        };
                        send.send_response(http_json(status, &body));
                    }
                })
            };
            let client = rt.block_on(async { kube::Client::new(svc, "ns") });
            let ctx = K8sContext::new(client);
            let accept_for_test = Arc::clone(&accept);
            rt.block_on(rt.spawn(async move {
                let mut engine = Engine::new();
                engine.register_static_module("k8s", k8s_module_with(ctx).into());
                // Premier appel : la discovery rate → exception script, JAMAIS de
                // panique (toute panique serait capturée ici — et ferait échouer le
                // test quand même).
                let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    engine.eval::<()>(r#"k8s::resource("pods")"#)
                }));
                match first {
                    Ok(Err(e)) => assert!(
                        e.to_string().contains("K8s error"),
                        "l'échec de discovery est rendu en exception script : {e}"
                    ),
                    Ok(Ok(v)) => panic!("le premier appel doit échouer : {v:?}"),
                    Err(payload) => panic!(
                        "panique capturée : la découverte en échec ne doit jamais paniquer ({payload:?})"
                    ),
                }
                // Rien n'est mémorisé : le second appel réessaie la discovery —
                // acceptée cette fois — et résout.
                accept_for_test.store(true, std::sync::atomic::Ordering::Relaxed);
                assert!(
                    engine
                        .eval::<bool>(r#"k8s::resource("pods").exist()"#)
                        .expect("le second appel résout"),
                    "la ressource résout au second appel"
                );
            }))
            .unwrap();
            resp.abort();
            drop(rt);
            assert!(
                hits.load(std::sync::atomic::Ordering::Relaxed) >= 2,
                "l'échec ne doit pas être mémorisé : `/apis` a été touché {} fois, au moins 2 attendues",
                hits.load(std::sync::atomic::Ordering::Relaxed)
            );
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::instance_discovery_failure_is_an_error_not_a_panic_in_a_fresh_process",
        );
    }

    // Scenario « instance, raw, workloads et refresh restent sur son client » :
    // processus neuf SANS AUCUN provider global, un seul faux apiserver d'instance.
    // Le module d'instance appelle `new_raw().get_url`, les quatre constructeurs de
    // workloads, `resource(...)` (première résolution) puis `update_crd_cache` :
    // chaque requête doit partir vers CE serveur — un repli sur le contexte global
    // paniquerait « k8s context not initialized » (`GET_CLIENT` non posé) et le fils
    // échouerait — et le refresh doit redemander la discovery à ce serveur.
    #[test]
    fn instance_raw_workloads_and_refresh_stay_on_their_client_in_a_fresh_process() {
        const MARKER: &str = "VYVIL_K8S_INSTANCE_RAW_WL_CHILD";
        if std::env::var_os(MARKER).is_some() {
            assert!(!context_is_wired(), "processus frais : rien de câblé");
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let (svc, handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            let seen: Seen = Arc::default();
            let resp = spawn_instance_api(&rt, handle, "[]", false, Arc::clone(&seen));
            // Le client est bâti sur le runtime dédié (le `tower::Buffer` de
            // `Client::new` se spawn à la construction).
            let client = rt.block_on(async { kube::Client::new(svc, "ns") });
            let ctx = K8sContext::new(client);
            // Sur un worker (unique pont jouable sans cluster).
            rt.block_on(rt.spawn(async {
                let mut engine = Engine::new();
                engine.register_static_module("k8s", k8s_module_with(ctx).into());
                // Première résolution : peuple le cache de discovery de l'instance.
                assert!(
                    engine
                        .eval::<bool>(r#"k8s::resource("Pod", "app").exist()"#)
                        .expect("la résolution passe sur le serveur d'instance"),
                    "Pod résout par la discovery d'instance"
                );
                // Raw : URL verbatim, corps JSON seul — `/version` n'est jamais
                // demandé par autre chose dans ce flux.
                assert_eq!(
                    engine
                        .eval::<String>(r#"k8s::new_raw().get_url("/version").major"#)
                        .expect("new_raw().get_url passe"),
                    "1",
                    "le corps JSON seul traverse le client d'instance"
                );
                // Quatre constructeurs de workloads (typo `get_deamonset` verrouillée) :
                // chacun relit le nom servi par le serveur d'instance.
                for (script, want) in [
                    (
                        r#"let d = k8s::get_deployment("app", "web"); d.metadata.name"#,
                        "web",
                    ),
                    (
                        r#"let d = k8s::get_deamonset("app", "d1"); d.metadata.name"#,
                        "d1",
                    ),
                    (
                        r#"let d = k8s::get_statefulset("app", "db"); d.metadata.name"#,
                        "db",
                    ),
                    (r#"let d = k8s::get_job("app", "j1"); d.metadata.name"#, "j1"),
                ] {
                    assert_eq!(
                        engine.eval::<String>(script).expect("le workload passe"),
                        want,
                        "« {script} » relit le nom servi par le serveur d'instance"
                    );
                }
                // Refresh après une première résolution : redemande la discovery.
                let _ = engine
                    .eval::<Dynamic>(r"k8s::update_crd_cache()")
                    .expect("update_crd_cache s'exécute");
            }))
            .unwrap();
            resp.abort();
            drop(rt);
            assert!(
                !context_is_wired(),
                "aucun chemin du flux n'a câblé le contexte global"
            );
            let lines = seen_lines(&seen);
            // Chaque requête est partie vers le serveur d'instance.
            for want in [
                "GET /apis/apiregistration.k8s.io/v1/apiservices|",
                "GET /version|",
                "GET /apis/apps/v1/namespaces/app/deployments/web|",
                "GET /apis/apps/v1/namespaces/app/daemonsets/d1|",
                "GET /apis/apps/v1/namespaces/app/statefulsets/db|",
                "GET /apis/batch/v1/namespaces/app/jobs/j1|",
            ] {
                assert!(
                    lines.iter().any(|l| l.starts_with(want)),
                    "requête attendue {want} absente, vues : {lines:?}"
                );
            }
            // Le refresh a redemandé la discovery : `/apis` touché au moins deux fois
            // (première résolution + refresh).
            let apis = lines.iter().filter(|l| l.starts_with("GET /apis|")).count();
            assert!(
                apis >= 2,
                "le refresh redemande la discovery : `GET /apis|` compté {apis} fois, au moins 2 attendues : {lines:?}"
            );
            println!("{CHILD_ASSERTED}");
            return;
        }
        spawn_k8s_child(
            MARKER,
            "k8s::tests::instance_raw_workloads_and_refresh_stay_on_their_client_in_a_fresh_process",
        );
    }

    // Scenario « instance, même surface que le module global » : les deux ensembles
    // de signatures de fonctions sont égaux (même liste, mêmes noms courts).
    // Introspection par `collect_fn_metadata` (feature `internals` toujours activée) :
    // nom, espace de noms et hash — calculé par rhai depuis le nom qualifié ET les types
    // des paramètres, c'est la surface de signature. Rejouable en process :
    // l'enregistrement seul n'appelle rien.
    #[test]
    fn instance_module_has_the_same_surface_as_the_global_module() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        // Le client n'est JAMAIS appelé : le service mock reste sans pilote (l'enregistrement
        // seul n'appelle rien).
        let client = rt.block_on(async {
            let (svc, _handle) = tower_test::mock::pair::<http::Request<Body>, http::Response<Body>>();
            kube::Client::new(svc, "ns")
        });
        let surface_of = |module: Module| -> Vec<String> {
            let mut engine = Engine::new();
            engine.register_static_module("k8s", module.into());
            let mut surface: Vec<String> = engine
                .collect_fn_metadata(
                    None,
                    |f| {
                        let m = &f.metadata;
                        Some(format!("{}|{:?}|{}", m.name, m.namespace, m.hash))
                    },
                    false,
                )
                .into_iter()
                .collect();
            surface.sort();
            surface
        };
        let global = surface_of(k8s_module());
        let instance = surface_of(k8s_module_with(K8sContext::new(client)));
        assert!(
            !global.is_empty(),
            "l'introspection doit voir la surface du module global"
        );
        assert_eq!(
            global, instance,
            "les deux ensembles de signatures de fonctions sont égaux"
        );
    }
}

/// Verrou du warn d'échec du pont de [`update_cache`] (k8s.sdd `Must`, décision du
/// développeur principal 2026-10-10) : le `.ok()` muet devient voie douce tracée. La
/// capture passe par le harnais partagé `crate::test_capture` (confiné au fil courant,
/// `src/test_capture.sdd`) — insensible aux warns des autres fils.
#[cfg(test)]
mod warn_tests {
    use super::update_cache;

    /// Scenario (k8s.sdd `Must`, amendé 2026-10-10) : appel de `update_cache` sur runtime
    /// `current_thread` — le pont `rt::block_on` refuse sans polliner le futur → UN warn de
    /// la famille `E_DISCOVERY_WARN` nommant l'exception du pont, rendu unité, sans panic.
    /// CACHE intact : sous `current_thread` le futur n'est jamais polliné, donc le `LazyLock`
    /// n'est pas touché — et tout touch hors cluster paniquerait « create discovery » (voie
    /// `populate_cache`) : l'absence de panic EST la preuve observable de l'intégrité.
    #[tokio::test(flavor = "current_thread")]
    async fn update_cache_bridge_failure_emits_one_family_warn_and_keeps_cache() {
        let ((), events) = crate::test_capture::capture_events(|| {
            update_cache(); // rend unité ; toute panique ferait échouer le test.
        });
        let warns = crate::test_capture::messages(&events);
        assert_eq!(
            warns.len(),
            1,
            "un seul warn attendu pour l'échec du pont, capturés : {warns:?}"
        );
        assert!(
            warns[0].contains("E_DISCOVERY_WARN: update_k8s_crd_cache")
                && warns[0].contains("requires a multi-thread tokio runtime"),
            "le warn doit porter la famille E_DISCOVERY_WARN et nommer l'exception du pont, obtenu : {:?}",
            warns[0]
        );
    }
}

#[cfg(all(test, feature = "metadata", feature = "k8s"))]
mod signatures_documentees {
    use super::*;

    /// Signatures attendues du groupe `k8sgeneric`, écrites à la main depuis les closures
    /// (vocabulaire du script ; retour fallible déballé ; retour absent quand l'unité).
    const SIGNATURES_ATTENDUES: &[(&str, &str)] = &[
        ("get$data", "get$data(obj: &mut DynamicObject) -> Dynamic"),
        ("get$kind", "get$kind(obj: &mut K8sObject) -> string"),
        (
            "get$original_kind",
            "get$original_kind(obj: &mut K8sObject) -> string",
        ),
        ("get$metadata", "get$metadata(obj: &mut K8sObject) -> Dynamic"),
        ("delete", "delete(obj: &mut K8sObject)"),
        (
            "wait_condition",
            "wait_condition(obj: &mut K8sObject, condition: string, timeout: i64)",
        ),
        (
            "wait_status",
            "wait_status(obj: &mut K8sObject, prop: string, timeout: i64)",
        ),
        (
            "wait_status_prop",
            "wait_status_prop(obj: &mut K8sObject, prop: string, timeout: i64)",
        ),
        (
            "wait_status_string",
            "wait_status_string(obj: &mut K8sObject, prop: string, value: string, timeout: i64)",
        ),
        (
            "wait_for",
            "wait_for(obj: &mut K8sObject, predicate: Fn, timeout: i64)",
        ),
        ("wait_deleted", "wait_deleted(obj: &mut K8sObject, timeout: i64)"),
        ("k8s_resource", "k8s_resource(name: string) -> K8sGeneric"),
        (
            "k8s_resource",
            "k8s_resource(name: string, ns: string) -> K8sGeneric",
        ),
        (
            "k8s_resource",
            "k8s_resource(api_version: string, name: string, ns: string) -> K8sGeneric",
        ),
        ("list", "list(h: &mut K8sGeneric) -> Dynamic"),
        ("list", "list(h: &mut K8sGeneric, labels: string) -> Dynamic"),
        ("update_k8s_crd_cache", "update_k8s_crd_cache()"),
        ("list_meta", "list_meta(h: &mut K8sGeneric) -> Dynamic"),
        ("get", "get(h: &mut K8sGeneric, name: string) -> Dynamic"),
        (
            "get_meta",
            "get_meta(h: &mut K8sGeneric, name: string) -> Dynamic",
        ),
        (
            "get_obj",
            "get_obj(h: &mut K8sGeneric, name: string) -> K8sObject",
        ),
        ("delete", "delete(h: &mut K8sGeneric, name: string)"),
        ("create", "create(h: &mut K8sGeneric, data: Dynamic) -> Dynamic"),
        (
            "replace",
            "replace(h: &mut K8sGeneric, name: string, data: Dynamic) -> Dynamic",
        ),
        (
            "patch",
            "patch(h: &mut K8sGeneric, name: string, data: Dynamic) -> Dynamic",
        ),
        (
            "apply",
            "apply(h: &mut K8sGeneric, name: string, data: Dynamic) -> Dynamic",
        ),
        ("exist", "exist(h: &mut K8sGeneric) -> Dynamic"),
        ("get$scope", "get$scope(h: &mut K8sGeneric) -> string"),
    ];

    /// Signatures du jumeau module (noms courts des libres de `k8s`, mêmes types).
    const SIGNATURES_JUMEAU: &[(&str, &str)] = &[
        ("get$data", "get$data(obj: &mut DynamicObject) -> Dynamic"),
        ("get$kind", "get$kind(obj: &mut K8sObject) -> string"),
        (
            "get$original_kind",
            "get$original_kind(obj: &mut K8sObject) -> string",
        ),
        ("get$metadata", "get$metadata(obj: &mut K8sObject) -> Dynamic"),
        ("delete", "delete(obj: &mut K8sObject)"),
        (
            "wait_condition",
            "wait_condition(obj: &mut K8sObject, condition: string, timeout: i64)",
        ),
        (
            "wait_status",
            "wait_status(obj: &mut K8sObject, prop: string, timeout: i64)",
        ),
        (
            "wait_status_prop",
            "wait_status_prop(obj: &mut K8sObject, prop: string, timeout: i64)",
        ),
        (
            "wait_status_string",
            "wait_status_string(obj: &mut K8sObject, prop: string, value: string, timeout: i64)",
        ),
        (
            "wait_for",
            "wait_for(obj: &mut K8sObject, predicate: Fn, timeout: i64)",
        ),
        ("wait_deleted", "wait_deleted(obj: &mut K8sObject, timeout: i64)"),
        ("resource", "resource(name: string) -> K8sGeneric"),
        ("resource", "resource(name: string, ns: string) -> K8sGeneric"),
        (
            "resource",
            "resource(api_version: string, name: string, ns: string) -> K8sGeneric",
        ),
        ("list", "list(h: &mut K8sGeneric) -> Dynamic"),
        ("list", "list(h: &mut K8sGeneric, labels: string) -> Dynamic"),
        ("update_crd_cache", "update_crd_cache()"),
        ("list_meta", "list_meta(h: &mut K8sGeneric) -> Dynamic"),
        ("get", "get(h: &mut K8sGeneric, name: string) -> Dynamic"),
        (
            "get_meta",
            "get_meta(h: &mut K8sGeneric, name: string) -> Dynamic",
        ),
        (
            "get_obj",
            "get_obj(h: &mut K8sGeneric, name: string) -> K8sObject",
        ),
        ("delete", "delete(h: &mut K8sGeneric, name: string)"),
        ("create", "create(h: &mut K8sGeneric, data: Dynamic) -> Dynamic"),
        (
            "replace",
            "replace(h: &mut K8sGeneric, name: string, data: Dynamic) -> Dynamic",
        ),
        (
            "patch",
            "patch(h: &mut K8sGeneric, name: string, data: Dynamic) -> Dynamic",
        ),
        (
            "apply",
            "apply(h: &mut K8sGeneric, name: string, data: Dynamic) -> Dynamic",
        ),
        ("exist", "exist(h: &mut K8sGeneric) -> Dynamic"),
        ("get$scope", "get$scope(h: &mut K8sGeneric) -> string"),
    ];

    /// Signatures que l'enregistreur ajoute à la base, directement sur l'engine.
    fn ajoutees_par_enregistreur() -> Vec<String> {
        let mut engine = rhai::Engine::new_raw();
        k8s_rhai_register(&mut engine);
        // `k8s_rhai_register` enregistre les trois groupes : ce groupe garde les siennes.
        engine
            .gen_fn_signatures(false)
            .into_iter()
            .filter(|s| SIGNATURES_ATTENDUES.iter().any(|(_, sig)| sig == s))
            .collect()
    }

    /// Signatures que le jumeau module ajoute à la base, enregistré sous `m` (préfixe `m::`
    /// retiré : seuls les noms et types comptent).
    fn ajoutees_par_module() -> Vec<String> {
        let mut engine = rhai::Engine::new_raw();
        engine.register_static_module("m", k8s_module().into());
        engine
            .gen_fn_signatures(false)
            .into_iter()
            .map(|s| s.strip_prefix("m::").map_or_else(|| s.clone(), str::to_string))
            .filter(|s| SIGNATURES_JUMEAU.iter().any(|(_, sig)| sig == s))
            .collect()
    }

    /// Égalité stricte (ensembles triés) entre les signatures ajoutées et la table.
    fn assert_egale_a_la_table(ajoutees: Vec<String>, table: &[(&str, &str)], face: &str) {
        let mut obtenues = ajoutees;
        obtenues.sort();
        let mut attendues: Vec<String> = table
            .iter()
            .map(|(_, signature)| (*signature).to_string())
            .collect();
        attendues.sort();
        assert_eq!(obtenues, attendues, "signatures de la face {face}");
    }

    #[test]
    fn scenario_signatures_documentees_enregistreur_egal_table() {
        assert_egale_a_la_table(ajoutees_par_enregistreur(), SIGNATURES_ATTENDUES, "enregistreur");
    }

    #[test]
    fn scenario_signatures_documentees_jumeau_module_egal_table() {
        assert_egale_a_la_table(ajoutees_par_module(), SIGNATURES_JUMEAU, "jumeau module");
    }

    #[test]
    fn scenario_signatures_documentees_completude() {
        assert_eq!(
            ajoutees_par_enregistreur().len(),
            SIGNATURES_ATTENDUES.len(),
            "une fonction du groupe sans entrée de table fait échouer ce test"
        );
        assert_eq!(
            ajoutees_par_module().len(),
            SIGNATURES_JUMEAU.len(),
            "jumeau module : une fonction sans entrée de table fait échouer ce test"
        );
    }

    #[test]
    fn scenario_signatures_documentees_sans_vocabulaire_rust() {
        let mut engine = rhai::Engine::new();
        k8s_rhai_register(&mut engine);
        for signature in engine.gen_fn_signatures(false) {
            assert!(
                !signature.contains("String") && !signature.contains("ImmutableString"),
                "signature hors vocabulaire rhai : {signature}"
            );
        }
    }
}

#[cfg(all(test, feature = "metadata", feature = "k8s"))]
mod signatures_documentees_raw {
    use super::*;

    /// Signatures attendues du groupe `k8sraw`, écrites à la main depuis les closures
    /// (vocabulaire du script ; retour fallible déballé ; retour absent quand l'unité).
    const SIGNATURES_ATTENDUES: &[(&str, &str)] = &[
        ("new_k8s_raw", "new_k8s_raw() -> K8sRaw"),
        ("get_url", "get_url(raw: &mut K8sRaw, url: string) -> Dynamic"),
        (
            "get_cluster_version",
            "get_cluster_version(raw: &mut K8sRaw) -> Dynamic",
        ),
        (
            "get_api_resources",
            "get_api_resources(raw: &mut K8sRaw) -> Dynamic",
        ),
    ];

    /// Signatures du jumeau module (noms courts des libres de `k8s`, mêmes types).
    const SIGNATURES_JUMEAU: &[(&str, &str)] = &[
        ("new_raw", "new_raw() -> K8sRaw"),
        ("get_url", "get_url(raw: &mut K8sRaw, url: string) -> Dynamic"),
        (
            "get_cluster_version",
            "get_cluster_version(raw: &mut K8sRaw) -> Dynamic",
        ),
        (
            "get_api_resources",
            "get_api_resources(raw: &mut K8sRaw) -> Dynamic",
        ),
    ];

    /// Signatures que l'enregistreur ajoute à la base, directement sur l'engine.
    fn ajoutees_par_enregistreur() -> Vec<String> {
        let mut engine = rhai::Engine::new_raw();
        k8s_rhai_register(&mut engine);
        // `k8s_rhai_register` enregistre les trois groupes : ce groupe garde les siennes.
        engine
            .gen_fn_signatures(false)
            .into_iter()
            .filter(|s| SIGNATURES_ATTENDUES.iter().any(|(_, sig)| sig == s))
            .collect()
    }

    /// Signatures que le jumeau module ajoute à la base, enregistré sous `m` (préfixe `m::`
    /// retiré : seuls les noms et types comptent).
    fn ajoutees_par_module() -> Vec<String> {
        let mut engine = rhai::Engine::new_raw();
        engine.register_static_module("m", k8s_module().into());
        engine
            .gen_fn_signatures(false)
            .into_iter()
            .map(|s| s.strip_prefix("m::").map_or_else(|| s.clone(), str::to_string))
            .filter(|s| SIGNATURES_JUMEAU.iter().any(|(_, sig)| sig == s))
            .collect()
    }

    /// Égalité stricte (ensembles triés) entre les signatures ajoutées et la table.
    fn assert_egale_a_la_table(ajoutees: Vec<String>, table: &[(&str, &str)], face: &str) {
        let mut obtenues = ajoutees;
        obtenues.sort();
        let mut attendues: Vec<String> = table
            .iter()
            .map(|(_, signature)| (*signature).to_string())
            .collect();
        attendues.sort();
        assert_eq!(obtenues, attendues, "signatures de la face {face}");
    }

    #[test]
    fn scenario_signatures_documentees_enregistreur_egal_table() {
        assert_egale_a_la_table(ajoutees_par_enregistreur(), SIGNATURES_ATTENDUES, "enregistreur");
    }

    #[test]
    fn scenario_signatures_documentees_jumeau_module_egal_table() {
        assert_egale_a_la_table(ajoutees_par_module(), SIGNATURES_JUMEAU, "jumeau module");
    }

    #[test]
    fn scenario_signatures_documentees_completude() {
        assert_eq!(
            ajoutees_par_enregistreur().len(),
            SIGNATURES_ATTENDUES.len(),
            "une fonction du groupe sans entrée de table fait échouer ce test"
        );
        assert_eq!(
            ajoutees_par_module().len(),
            SIGNATURES_JUMEAU.len(),
            "jumeau module : une fonction sans entrée de table fait échouer ce test"
        );
    }

    #[test]
    fn scenario_signatures_documentees_sans_vocabulaire_rust() {
        let mut engine = rhai::Engine::new();
        k8s_rhai_register(&mut engine);
        for signature in engine.gen_fn_signatures(false) {
            assert!(
                !signature.contains("String") && !signature.contains("ImmutableString"),
                "signature hors vocabulaire rhai : {signature}"
            );
        }
    }
}

#[cfg(all(test, feature = "metadata", feature = "k8s"))]
mod signatures_documentees_workload {
    use super::*;

    /// Signatures attendues du groupe `k8sworkload`, écrites à la main depuis les closures
    /// (vocabulaire du script ; retour fallible déballé ; retour absent quand l'unité).
    const SIGNATURES_ATTENDUES: &[(&str, &str)] = &[
        (
            "get_deployment",
            "get_deployment(namespace: string, name: string) -> K8sDeploy",
        ),
        ("get$metadata", "get$metadata(d: &mut K8sDeploy) -> Dynamic"),
        ("get$spec", "get$spec(d: &mut K8sDeploy) -> Dynamic"),
        ("get$status", "get$status(d: &mut K8sDeploy) -> Dynamic"),
        (
            "wait_available",
            "wait_available(d: &mut K8sDeploy, timeout: i64)",
        ),
        (
            "get_deamonset",
            "get_deamonset(namespace: string, name: string) -> K8sDaemonSet",
        ),
        ("get$metadata", "get$metadata(ds: &mut K8sDaemonSet) -> Dynamic"),
        ("get$spec", "get$spec(ds: &mut K8sDaemonSet) -> Dynamic"),
        ("get$status", "get$status(ds: &mut K8sDaemonSet) -> Dynamic"),
        (
            "wait_available",
            "wait_available(ds: &mut K8sDaemonSet, timeout: i64)",
        ),
        (
            "get_statefulset",
            "get_statefulset(namespace: string, name: string) -> K8sStatefulSet",
        ),
        (
            "get$metadata",
            "get$metadata(sts: &mut K8sStatefulSet) -> Dynamic",
        ),
        ("get$spec", "get$spec(sts: &mut K8sStatefulSet) -> Dynamic"),
        ("get$status", "get$status(sts: &mut K8sStatefulSet) -> Dynamic"),
        (
            "wait_available",
            "wait_available(sts: &mut K8sStatefulSet, timeout: i64)",
        ),
        ("get_job", "get_job(namespace: string, name: string) -> K8sJob"),
        ("get$metadata", "get$metadata(j: &mut K8sJob) -> Dynamic"),
        ("get$spec", "get$spec(j: &mut K8sJob) -> Dynamic"),
        ("get$status", "get$status(j: &mut K8sJob) -> Dynamic"),
        ("wait_done", "wait_done(j: &mut K8sJob, timeout: i64)"),
    ];

    /// Signatures du jumeau module (noms courts des libres de `k8s`, mêmes types).
    const SIGNATURES_JUMEAU: &[(&str, &str)] = &[
        (
            "get_deployment",
            "get_deployment(namespace: string, name: string) -> K8sDeploy",
        ),
        ("get$metadata", "get$metadata(d: &mut K8sDeploy) -> Dynamic"),
        ("get$spec", "get$spec(d: &mut K8sDeploy) -> Dynamic"),
        ("get$status", "get$status(d: &mut K8sDeploy) -> Dynamic"),
        (
            "wait_available",
            "wait_available(d: &mut K8sDeploy, timeout: i64)",
        ),
        (
            "get_deamonset",
            "get_deamonset(namespace: string, name: string) -> K8sDaemonSet",
        ),
        ("get$metadata", "get$metadata(ds: &mut K8sDaemonSet) -> Dynamic"),
        ("get$spec", "get$spec(ds: &mut K8sDaemonSet) -> Dynamic"),
        ("get$status", "get$status(ds: &mut K8sDaemonSet) -> Dynamic"),
        (
            "wait_available",
            "wait_available(ds: &mut K8sDaemonSet, timeout: i64)",
        ),
        (
            "get_statefulset",
            "get_statefulset(namespace: string, name: string) -> K8sStatefulSet",
        ),
        (
            "get$metadata",
            "get$metadata(sts: &mut K8sStatefulSet) -> Dynamic",
        ),
        ("get$spec", "get$spec(sts: &mut K8sStatefulSet) -> Dynamic"),
        ("get$status", "get$status(sts: &mut K8sStatefulSet) -> Dynamic"),
        (
            "wait_available",
            "wait_available(sts: &mut K8sStatefulSet, timeout: i64)",
        ),
        ("get_job", "get_job(namespace: string, name: string) -> K8sJob"),
        ("get$metadata", "get$metadata(j: &mut K8sJob) -> Dynamic"),
        ("get$spec", "get$spec(j: &mut K8sJob) -> Dynamic"),
        ("get$status", "get$status(j: &mut K8sJob) -> Dynamic"),
        ("wait_done", "wait_done(j: &mut K8sJob, timeout: i64)"),
    ];

    /// Signatures que l'enregistreur ajoute à la base, directement sur l'engine.
    fn ajoutees_par_enregistreur() -> Vec<String> {
        let mut engine = rhai::Engine::new_raw();
        k8s_rhai_register(&mut engine);
        // `k8s_rhai_register` enregistre les trois groupes : ce groupe garde les siennes.
        engine
            .gen_fn_signatures(false)
            .into_iter()
            .filter(|s| SIGNATURES_ATTENDUES.iter().any(|(_, sig)| sig == s))
            .collect()
    }

    /// Signatures que le jumeau module ajoute à la base, enregistré sous `m` (préfixe `m::`
    /// retiré : seuls les noms et types comptent).
    fn ajoutees_par_module() -> Vec<String> {
        let mut engine = rhai::Engine::new_raw();
        engine.register_static_module("m", k8s_module().into());
        engine
            .gen_fn_signatures(false)
            .into_iter()
            .map(|s| s.strip_prefix("m::").map_or_else(|| s.clone(), str::to_string))
            .filter(|s| SIGNATURES_JUMEAU.iter().any(|(_, sig)| sig == s))
            .collect()
    }

    /// Égalité stricte (ensembles triés) entre les signatures ajoutées et la table.
    fn assert_egale_a_la_table(ajoutees: Vec<String>, table: &[(&str, &str)], face: &str) {
        let mut obtenues = ajoutees;
        obtenues.sort();
        let mut attendues: Vec<String> = table
            .iter()
            .map(|(_, signature)| (*signature).to_string())
            .collect();
        attendues.sort();
        assert_eq!(obtenues, attendues, "signatures de la face {face}");
    }

    #[test]
    fn scenario_signatures_documentees_enregistreur_egal_table() {
        assert_egale_a_la_table(ajoutees_par_enregistreur(), SIGNATURES_ATTENDUES, "enregistreur");
    }

    #[test]
    fn scenario_signatures_documentees_jumeau_module_egal_table() {
        assert_egale_a_la_table(ajoutees_par_module(), SIGNATURES_JUMEAU, "jumeau module");
    }

    #[test]
    fn scenario_signatures_documentees_completude() {
        assert_eq!(
            ajoutees_par_enregistreur().len(),
            SIGNATURES_ATTENDUES.len(),
            "une fonction du groupe sans entrée de table fait échouer ce test"
        );
        assert_eq!(
            ajoutees_par_module().len(),
            SIGNATURES_JUMEAU.len(),
            "jumeau module : une fonction sans entrée de table fait échouer ce test"
        );
    }

    #[test]
    fn scenario_signatures_documentees_sans_vocabulaire_rust() {
        let mut engine = rhai::Engine::new();
        k8s_rhai_register(&mut engine);
        for signature in engine.gen_fn_signatures(false) {
            assert!(
                !signature.contains("String") && !signature.contains("ImmutableString"),
                "signature hors vocabulaire rhai : {signature}"
            );
        }
    }
}

// Table « Fusion en `k8s` » et « Noms courts du jumeau » (décision du 2026-11-06, ./k8s.sdd) :
// écrite à la main. Une seule liste d'entrées ; les LIBRES (nom de l'enregistreur → nom du
// jumeau) sont qualifiées seulement dans le jumeau ; les MÉTHODES et accesseurs gardent le même
// nom des deux côtés, espace global.
#[cfg(all(test, feature = "k8s"))]
mod table_noms_courts {
    use super::*;
    use std::collections::BTreeSet;

    /// Libres de `k8s` : (nom de l'enregistreur, nom du jumeau module).
    const LIBRES: [(&str, &str); 7] = [
        ("k8s_resource", "resource"),
        ("update_k8s_crd_cache", "update_crd_cache"),
        ("new_k8s_raw", "new_raw"),
        ("get_deployment", "get_deployment"),
        ("get_deamonset", "get_deamonset"),
        ("get_statefulset", "get_statefulset"),
        ("get_job", "get_job"),
    ];

    /// Méthodes et accesseurs (`get$…`) : même nom, espace global des deux côtés.
    const METHODES: [&str; 29] = [
        "list",
        "list_meta",
        "get",
        "get_meta",
        "get_obj",
        "delete",
        "create",
        "replace",
        "patch",
        "apply",
        "exist",
        "wait_condition",
        "wait_status",
        "wait_status_prop",
        "wait_status_string",
        "wait_for",
        "wait_deleted",
        "get$data",
        "get$kind",
        "get$original_kind",
        "get$metadata",
        "get$scope",
        "get_url",
        "get_cluster_version",
        "get_api_resources",
        "wait_available",
        "wait_done",
        "get$spec",
        "get$status",
    ];

    fn noms_de(engine: &Engine) -> BTreeSet<String> {
        engine
            .collect_fn_metadata(None, |f| Some(f.metadata.name.to_string()), false)
            .into_iter()
            .collect()
    }

    fn ajoutes_par_enregistreur() -> BTreeSet<String> {
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        noms_de(&engine)
            .difference(&noms_de(&Engine::new()))
            .cloned()
            .collect()
    }

    fn ajoutes_par_module() -> BTreeSet<String> {
        let mut engine = Engine::new();
        engine.register_static_module("m", k8s_module().into());
        noms_de(&engine)
            .difference(&noms_de(&Engine::new()))
            .map(|nom| nom.strip_prefix("m::").unwrap_or(nom).to_string())
            .collect()
    }

    /// Noms des fonctions de l'engine dont l'espace est `Internal` : les libres du jumeau,
    /// appelables seulement qualifiées (`FuncMetadata::namespace`, pas le nom affiché).
    fn noms_internes(engine: &rhai::Engine) -> std::collections::BTreeSet<String> {
        engine
            .collect_fn_metadata(
                None,
                |f| {
                    (f.metadata.namespace == rhai::FnNamespace::Internal).then(|| f.metadata.name.to_string())
                },
                false,
            )
            .into_iter()
            .collect()
    }

    #[test]
    fn table_enregistreur_garde_les_noms_historiques() {
        let attendus: BTreeSet<String> = LIBRES
            .iter()
            .map(|(global, _)| (*global).to_string())
            .chain(METHODES.iter().map(|nom| (*nom).to_string()))
            .collect();
        assert_eq!(ajoutes_par_enregistreur(), attendus);
    }

    #[test]
    fn table_jumeau_pose_les_noms_courts_et_les_methodes() {
        let attendus: BTreeSet<String> = LIBRES
            .iter()
            .map(|(_, court)| (*court).to_string())
            .chain(METHODES.iter().map(|nom| (*nom).to_string()))
            .collect();
        assert_eq!(ajoutes_par_module(), attendus);
    }

    #[test]
    fn table_libre_courte_inconnue_nue_et_qualifiee_disponible() {
        let mut engine = Engine::new();
        engine.register_static_module("k8s", k8s_module().into());
        let erreur = engine
            .eval::<Dynamic>(r#"resource("pods")"#)
            .expect_err("une libre du jumeau ne se résout jamais nue");
        assert!(erreur.to_string().contains("not found"), "appel nu : {erreur}");
        let internes = noms_internes(&engine);
        for (_, court) in LIBRES {
            assert!(
                internes.contains(court),
                "`{court}` absent des fonctions qualifiées du jumeau"
            );
        }
    }
}

// Collision « `k8s` + `http` » (Must « Fusion en `k8s` » de ./k8s.sdd) : `get`, `delete` et `patch`
// existent dans les deux registres ; le dispatch se fait sur le type du premier argument.
#[cfg(all(test, feature = "k8s", feature = "http"))]
mod collision_k8s_http {
    use super::*;

    fn noms_de(engine: &Engine) -> Vec<String> {
        engine.collect_fn_metadata(None, |f| Some(f.metadata.name.to_string()), false)
    }

    #[test]
    fn get_delete_patch_coexistent_sur_un_meme_engine() {
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        crate::http::http_rhai_register(&mut engine);
        let noms = noms_de(&engine);
        for nom in ["get", "delete", "patch"] {
            let occurrences = noms.iter().filter(|n| n.as_str() == nom).count();
            assert!(
                occurrences >= 2,
                "`{nom}` : une surcharge par type attendue, trouvé {occurrences}"
            );
        }
    }

    #[test]
    fn le_type_de_chaque_objet_reste_correct_apres_collision() {
        let mut engine = Engine::new();
        k8s_rhai_register(&mut engine);
        crate::http::http_rhai_register(&mut engine);
        let type_client: String = engine
            .eval(r#"let c = new_http_client("http://127.0.0.1:1"); c.add_header("k", "v"); type_of(c)"#)
            .expect("le client HTTP se construit et reçoit un en-tête après la collision");
        assert_eq!(type_client, "RestClient");
    }
}
