//! Harnais partagé de capture `tracing` pour les tests (issue vynil-org/vynil-core#80,
//! `src/test_capture.sdd`).
//!
//! `tracing-core` calcule l'intérêt d'un callsite auprès du seul défaut DU FIL QUI LE DÉCOUVRE,
//! tant qu'un seul dispatcher est enregistré : un test voisin sans subscriber peut mettre un
//! callsite en cache à « jamais » et vider la capture d'un autre (CI rouge de la PR #77). Ce
//! module est l'unique façon de capturer des évènements dans les tests : la protection vit dans
//! le helper, donc impossible à oublier.

use std::sync::{Arc, Mutex};
use tracing_subscriber::layer::SubscriberExt as _;

/// Un champ d'évènement capturé : niveau de l'évènement, nom du champ, valeur formatée par
/// `Debug`. Les évènements sont rendus par CHAMP, sans filtrage de niveau ni de champ — au
/// consommateur de filtrer.
#[derive(Debug, Clone)]
pub(crate) struct CapturedEvent {
    /// Niveau de l'évènement.
    pub(crate) level: tracing::Level,
    /// Nom du champ.
    pub(crate) field: &'static str,
    /// Valeur formatée par `Debug`.
    pub(crate) value: String,
}

/// Exécute `run` sous un subscriber de capture confiné au fil courant et rend sa sortie et les
/// évènements, dans l'ordre d'émission.
pub(crate) fn capture_events<T>(run: impl FnOnce() -> T) -> (T, Vec<CapturedEvent>) {
    keep_callsite_interest_shared();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let subscriber =
        tracing_subscriber::registry::Registry::default().with(CaptureLayer(Arc::clone(&captured)));
    // Seule exemption `disallowed_methods` de la crate (src/test_capture.sdd, Must) : la capture
    // de test est LE chemin autorisé de pose d'un subscriber `tracing` ; ../clippy.toml
    // (../tooling.sdd) l'interdit partout ailleurs.
    #[allow(clippy::disallowed_methods)]
    let out = tracing::subscriber::with_default(subscriber, run);
    (out, captured.lock().unwrap().clone())
}

/// Rend les seules valeurs du champ `message`, dans l'ordre.
pub(crate) fn messages(events: &[CapturedEvent]) -> Vec<String> {
    events
        .iter()
        .filter(|event| event.field == "message")
        .map(|event| event.value.clone())
        .collect()
}

// Tant qu'un seul dispatcher est enregistré, `tracing-core` calcule l'intérêt d'un callsite
// auprès du seul défaut DU FIL QUI LE DÉCOUVRE : un test voisin sans subscriber peut mettre un
// callsite en cache à « jamais » et vider une capture. Deux dispatchers inertes vivant aussi
// longtemps que le processus interdisent ce raccourci, sans rien installer en global.
fn keep_callsite_interest_shared() {
    static INERT: std::sync::OnceLock<[tracing::Dispatch; 2]> = std::sync::OnceLock::new();
    INERT.get_or_init(|| {
        std::array::from_fn(|_| tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default()))
    });
}

/// Couche de capture : retient (niveau, champ, valeur formatée par `Debug`) de CHAQUE champ de
/// chaque évènement, dans l'ordre d'émission.
struct CaptureLayer(Arc<Mutex<Vec<CapturedEvent>>>);

impl<S: tracing::Subscriber> tracing_subscriber::layer::Layer<S> for CaptureLayer {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let mut visitor = FieldCollect(Vec::new());
        event.record(&mut visitor);
        let level = *event.metadata().level();
        let mut sink = self.0.lock().unwrap();
        for (field, value) in visitor.0 {
            sink.push(CapturedEvent { level, field, value });
        }
    }
}

/// Seul `record_debug` est implémenté, conformément au contrat « valeur formatée par `Debug` » :
/// le champ `message` arrive en `fmt::Arguments` (rendu SANS guillemets) et les champs chaîne
/// passent par le `record_str` par défaut → `record_debug` (rendus AVEC guillemets).
struct FieldCollect(Vec<(&'static str, String)>);

impl tracing::field::Visit for FieldCollect {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push((field.name(), format!("{value:?}")));
    }
}

mod tests {
    use super::{capture_events, messages};

    // ── Scenario « évènements et champs rendus dans l'ordre » ──

    /// Then : la sortie de la closure est `42` ; les évènements capturés portent dans l'ordre
    /// (WARN, `message`, `un`) puis (INFO, `err`, `"boum"` au format `Debug`), et `messages`
    /// rend `["un"]`.
    #[test]
    fn events_and_fields_are_rendered_in_order() {
        let (out, events) = capture_events(|| {
            tracing::warn!("un");
            tracing::info!(err = "boum");
            42
        });
        assert_eq!(out, 42);
        let captured: Vec<_> = events
            .iter()
            .map(|event| (event.level, event.field, event.value.as_str()))
            .collect();
        assert_eq!(
            captured,
            [
                (tracing::Level::WARN, "message", "un"),
                (tracing::Level::INFO, "err", "\"boum\""),
            ],
            "les évènements doivent porter niveau, nom de champ et valeur au format Debug, dans \
             l'ordre d'émission"
        );
        assert_eq!(messages(&events), vec!["un".to_string()]);
    }

    // ── Scenario « callsite découvert d'abord par un fil sans subscriber » ──

    /// Callsite propre à ce test, qu'aucun autre code n'atteint.
    fn emit() {
        tracing::warn!("course");
    }

    /// Then : l'évènement du fil courant (sous le subscriber de capture) est capturé, et celui
    /// émis par un fil fraîchement créé sans subscriber ne l'est pas. Sans les deux dispatchers
    /// inertes, ce test lancé SEUL échoue (preuve par mutation, `src/test_capture.sdd`).
    #[test]
    fn callsite_first_discovered_by_a_thread_without_subscriber() {
        let ((), events) = capture_events(|| {
            std::thread::spawn(emit).join().unwrap();
            emit();
        });
        assert_eq!(
            messages(&events),
            vec!["course".to_string()],
            "seul l'évènement du fil courant doit être capturé, exactement une fois"
        );
    }
}
