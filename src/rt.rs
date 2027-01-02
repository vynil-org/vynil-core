//! Async → sync bridge, shared by the network-facing modules (`http`, `oci`, `s3`, `k8s`),
//! which expose synchronous functions to Rhai scripts while every network call underneath
//! is `tokio`-async, and public (feature `rt`) for consumers doing the same. Two faces of
//! one strategy table: [`crate::rt::block_on`], the single-use bridge, and
//! [`crate::rt::Bridge`], the reusable one that keeps its runtime for the whole exchange.
//! No panic escapes towards the host. The module knows nothing of Rhai: callers convert the
//! error themselves.

use std::future::Future;

use tokio::{
    runtime::{Builder, Handle, Runtime, RuntimeFlavor},
    task::block_in_place,
};

use crate::{Error, Result, cancel};

/// Drive `fut` to completion from a synchronous caller and return its output, without
/// ever panicking the host.
///
/// This is the bridge for native functions called from a synchronous Rhai script (MCP or
/// inference calls of a consumer, the `http`/`oci`/`s3`/`k8s` modules, …): the script
/// cannot `.await`, so the async work runs here, to completion, on the calling thread.
///
/// This is the single-use bridge: a [`Bridge`] employed one time, with the one
/// implementation of the strategies it carries. Keep a [`Bridge`] alive across the
/// executions of an exchange instead, when they must share one runtime.
///
/// # Strategy
///
/// Chosen in this order, from [`Handle::try_current`]:
///
/// - a **multi-thread** tokio runtime is running on this thread: the thread is blocked with
///   [`block_in_place`] and `fut` is driven through the live [`Handle`] (the runtime's
///   worker threads keep making progress meanwhile);
/// - **no runtime** on this thread: a temporary `current_thread` runtime is built with
///   `enable_all`, `fut` is driven on it, and the runtime is dropped on return. This is a
///   *fallback*: it pays one runtime construction per call. In production, scripts run
///   inside the consumer's own runtime and this branch is not reached;
/// - a **`current_thread`** runtime is running: [`block_in_place`] would panic there, so
///   `fut` is never polled and an error is returned instead.
///
/// # Cancellation
///
/// If the calling thread carries a [`CancelToken`](crate::cancel::CancelToken) installed by
/// [`cancel::scope`], it is honoured in all three strategies, without any change to this
/// signature:
///
/// - a token already cancelled at entry refuses `fut` unpolled, before a strategy is chosen;
/// - a token cancelled while `fut` runs makes `block_on` abandon (drop) `fut`, not leave it
///   running in the background, and return the error as soon as the cancellation wakes the
///   waiting thread (no polling).
///
/// The race is a `tokio::select!` between `fut` and the token's cancellation future
/// ([`CancelToken::cancelled`](crate::cancel::CancelToken)), on the same runtime: no thread,
/// no extra task, no timer. Without a token the path is exactly the token-less one.
///
/// **The runtime needs no time driver**: a consumer runtime built without `enable_time` or
/// `enable_all()` works under a token as well, the cancellation being a wake-up and not a
/// timer. The temporary runtime of the fallback is built with `enable_all()` as before.
///
/// # Errors
///
/// - [`Error::Cancelled`] when the token of the thread is cancelled, before or during
///   the execution, whatever the strategy;
/// - [`Error::Other`] `requires a multi-thread tokio runtime` when a `current_thread` runtime
///   is running on the calling thread (`fut` is then not executed);
/// - [`Error::Stdio`] when the temporary runtime of the fallback cannot be built (descriptor
///   exhaustion, for example).
///
/// # Trait bounds
///
/// `fut` need not be [`Send`]: it is always driven on the calling thread.
///
/// # Panics
///
/// This function adds no panic of its own. A panic raised by `fut` propagates untouched, as
/// does the panic of a token-aware call on a runtime without a time driver (see above).
pub fn block_on<F: Future>(fut: F) -> Result<F::Output> {
    let mut bridge = Bridge::default();
    bridge.block_on(fut)
}

/// Reusable async → sync bridge, local to one exchange (issues #92, #94): the protocol
/// clients of a consumer (`miryad-connectors`) drive several calls of the same exchange
/// through one value.
///
/// A `Bridge` is a [`block_on`] value kept alive across executions: every execution
/// follows the **same strategies**, the **same cancellation token** and returns the
/// **same errors** as [`block_on`] — but, without a current runtime on the calling
/// thread, it builds its temporary `current_thread` runtime on the **first** execution
/// and **keeps it** until the bridge is dropped, instead of dropping it on return.
///
/// Why: the connection and the timer of a `reqwest` exchange are tied to the runtime
/// that issued the request; reading the body from a second runtime panics. [`block_on`]
/// is this bridge employed a single time: one implementation of the strategies, this one.
///
/// # Strategy
///
/// Chosen per execution, in this order, from [`Handle::try_current`]:
///
/// - a **multi-thread** tokio runtime is running on this thread: the thread is blocked with
///   [`block_in_place`] and the future is driven through the live [`Handle`] (the kept
///   runtime stays idle for the exchange);
/// - **no runtime** on this thread: the kept `current_thread` runtime drives the future,
///   built with `enable_all` on the first execution and kept until the bridge is dropped;
/// - a **`current_thread`** runtime is running: [`block_in_place`] would panic there, so
///   the future is never polled and an error is returned instead.
///
/// # Cancellation
///
/// The thread's [`CancelToken`](crate::cancel::CancelToken), when [`cancel::scope`]
/// installed one, is honoured on **every** execution, exactly as in [`block_on`]:
/// cancelled at entry, the future is refused unpolled; cancelled while it runs, the
/// future is abandoned (dropped) and the error is returned as soon as the cancellation
/// wakes the waiting thread. The token is read from the thread at each execution, never
/// taken as a parameter.
///
/// # Errors
///
/// The errors of [`block_on`], one per execution:
///
/// - [`Error::Cancelled`] when the token of the thread is cancelled, before or during
///   the execution, whatever the strategy;
/// - [`Error::Other`] `requires a multi-thread tokio runtime` when a `current_thread` runtime
///   is running on the calling thread (the future is then not executed);
/// - [`Error::Stdio`] when the kept runtime cannot be built (descriptor exhaustion, for
///   example).
///
/// # Trait bounds
///
/// The future need not be [`Send`]: it is always driven on the calling thread.
///
/// # Panics
///
/// This type adds no panic of its own. A panic raised by a future propagates untouched.
#[derive(Default)]
pub struct Bridge {
    runtime: Option<Runtime>,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        // Arrêt sans attendre : la `Drop` de `Runtime` panique dans un contexte
        // async (Must « Détruire un Bridge sans paniquer, où que ce soit »).
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

impl Bridge {
    /// A bridge with no runtime yet: the temporary runtime is built on the first
    /// execution that needs one, and kept until the bridge is dropped.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Drive `fut` to completion on this bridge and return its output, with the
    /// strategies, the cancellation token and the errors documented on [`Bridge`].
    ///
    /// # Errors
    ///
    /// The three errors of [`Bridge`], for this execution: [`Error::Cancelled`] when the
    /// thread's token is cancelled, [`Error::Other`] `requires a multi-thread tokio
    /// runtime` on a `current_thread` runtime, [`Error::Stdio`] when the kept runtime
    /// cannot be built.
    pub fn block_on<F: Future>(&mut self, fut: F) -> Result<F::Output> {
        // The thread's token, read once per execution: cancelled at entry, nothing is
        // polled — whichever strategy would have run.
        let token = cancel::current();
        if token.as_ref().is_some_and(cancel::CancelToken::is_cancelled) {
            return Err(Error::Cancelled);
        }
        if let Ok(handle) = Handle::try_current() {
            return match handle.runtime_flavor() {
                RuntimeFlavor::MultiThread => block_in_place(|| handle.block_on(drive(fut, token))),
                // `CurrentThread` (and any hypothetical future non-multi-thread flavor)
                // cannot host `block_in_place`: refuse without touching the future.
                RuntimeFlavor::CurrentThread | _ => {
                    Err(Error::Other("requires a multi-thread tokio runtime".to_string()))
                }
            };
        }
        // No runtime on this thread: the kept `current_thread` runtime, built on the
        // first execution, drives the future and survives until the bridge is dropped.
        let runtime = match self.runtime.take() {
            Some(runtime) => runtime,
            None => Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(Error::Stdio)?,
        };
        let out = runtime.block_on(drive(fut, token));
        self.runtime = Some(runtime);
        out
    }
}

/// Drive `fut`, racing it against the thread's cancellation token when there is one: a
/// `tokio::select!` between `fut` and the token's cancellation future, woken by `cancel()`
/// (no thread, no task, no timer). Whichever arm loses, `fut` is dropped: on cancellation
/// the future is abandoned, not left running. Without a token this is `fut.await`, the
/// exact pre-cancellation path.
async fn drive<F: Future>(fut: F, token: Option<cancel::CancelToken>) -> Result<F::Output> {
    let Some(token) = token else {
        return Ok(fut.await);
    };
    tokio::select! {
        biased;
        out = fut => Ok(out),
        () = token.cancelled() => Err(Error::Cancelled),
    }
}

#[cfg(test)]
mod tests {
    use super::{Bridge, block_on};
    use crate::{Error, cancel, cancel::CancelToken};
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };

    // ── Scenario « multi-thread, le futur s'exécute » ──
    #[tokio::test(flavor = "multi_thread")]
    async fn multi_thread_runs_the_future() {
        let out = block_on(async { 42_i32 });
        assert_eq!(out.unwrap(), 42);
    }

    // ── Scenario « sans runtime, un runtime temporaire sert » ──
    #[test]
    fn without_runtime_a_temporary_runtime_serves() {
        let out = block_on(async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            "ok"
        });
        assert_eq!(out.unwrap(), "ok");
    }

    // ── Scenario « current_thread rend une erreur explicite » ──
    // Le futur n'est pas exécuté : verrouillé par un flag observable, pas par un
    // simple `is_err()`.
    #[tokio::test(flavor = "current_thread")]
    async fn current_thread_returns_explicit_error_and_never_runs_the_future() {
        let ran = Rc::new(RefCell::new(false));
        let ran_in_fut = Rc::clone(&ran);
        let res = block_on(async move {
            *ran_in_fut.borrow_mut() = true;
            1_i32
        });
        match res {
            Err(Error::Other(msg)) => {
                assert!(
                    msg.contains("requires a multi-thread tokio runtime"),
                    "message attendu explicite, obtenu : {msg}"
                );
            }
            other => panic!("Error::Other attendu, rendu : {other:?}"),
        }
        assert!(
            !*ran.borrow(),
            "le futur ne doit pas être exécuté sur current_thread"
        );
    }

    // ── Scenario « appel imbriqué » ──
    // Le block_on intérieur tourne dans le runtime temporaire (current_thread) du
    // block_on extérieur : il doit rendre l'erreur explicite, sans paniquer, et sans
    // exécuter son futur (flag observable).
    #[test]
    fn nested_call_from_the_temporary_runtime_returns_the_error() {
        let inner_ran = Rc::new(RefCell::new(false));
        let flag = Rc::clone(&inner_ran);
        let outer = block_on(async move {
            // contexte : runtime temporaire current_thread du block_on extérieur
            block_on(async move {
                *flag.borrow_mut() = true;
            })
        });
        let inner_res = outer.expect("l'extérieur doit s'exécuter sur le runtime temporaire");
        match inner_res {
            Err(Error::Other(msg)) => {
                assert!(
                    msg.contains("requires a multi-thread tokio runtime"),
                    "message attendu explicite, obtenu : {msg}"
                );
            }
            other => panic!("Error::Other attendu côté intérieur, rendu : {other:?}"),
        }
        assert!(
            !*inner_ran.borrow(),
            "le futur intérieur ne doit pas être exécuté"
        );
    }

    // ── Scenario « futur non Send » ──
    // Le `Rc` est vivant à travers le point d'attente : le futur du bloc async n'est
    // pas `Send`. Aucune borne `Send` n'étant exigée, cela compile et s'exécute.
    #[test]
    fn non_send_future_compiles_and_runs() {
        let data = Rc::new(String::from("rc-held-across-await"));
        let held_len = block_on(async move {
            tokio::time::sleep(std::time::Duration::ZERO).await;
            data.len() // `data` (Rc, non Send) traverse le point d'attente
        });
        assert_eq!(held_len.unwrap(), "rc-held-across-await".len());
    }

    // ── Scenario « annulation avant l'appel » ──
    // Jeton déjà annulé, portée ouverte : le futur ne doit pas être interrogé du tout
    // (drapeau observable), l'erreur est `Error::Cancelled`. Joué hors de tout runtime ; le
    // jumeau multi_thread ci-dessous couvre l'autre face.
    #[test]
    fn cancelled_token_before_call_errors_without_polling_outside_runtime() {
        let token = CancelToken::new();
        token.cancel();
        let ran = Rc::new(Cell::new(false));
        let ran_in_fut = Rc::clone(&ran);
        let res = cancel::scope(&token, move || {
            block_on(async move {
                ran_in_fut.set(true);
                7_u8
            })
        });
        match res {
            Err(Error::Cancelled) => {}
            other => panic!("Error::Cancelled attendu, rendu : {other:?}"),
        }
        assert!(
            !ran.get(),
            "le futur ne doit pas être interrogé quand le jeton est déjà annulé"
        );
    }

    // ── Scenario « annulation avant l'appel » (face multi-thread) ──
    // « le résultat est le même sous un runtime multi-thread » : le corps du test
    // n'a aucun point d'attente, la portée et l'appel restent sur le même fil.
    #[tokio::test(flavor = "multi_thread")]
    async fn cancelled_token_before_call_errors_without_polling_multithread() {
        let token = CancelToken::new();
        token.cancel();
        let ran = Rc::new(Cell::new(false));
        let ran_in_fut = Rc::clone(&ran);
        let res = cancel::scope(&token, move || {
            block_on(async move {
                ran_in_fut.set(true);
                7_u8
            })
        });
        match res {
            Err(Error::Cancelled) => {}
            other => panic!("Error::Cancelled attendu, rendu : {other:?}"),
        }
        assert!(
            !ran.get(),
            "le futur ne doit pas être interrogé quand le jeton est déjà annulé"
        );
    }

    /// Témoin de destruction : lève son drapeau à la `Drop` du futur qui le porte.
    struct DropWitness(Rc<Cell<bool>>);

    impl Drop for DropWitness {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }

    /// Futur qui dort 30 s en portant un témoin de destruction (abandon = `Drop` =
    /// drapeau levé ; fin normale = drapeau levé aussi, mais elle n'arrive pas ici).
    async fn thirty_second_sleeper(dropped: Rc<Cell<bool>>) {
        let _witness = DropWitness(dropped);
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
    }

    /// Cœur des deux faces du Scenario « annulation pendant l'attente » : réveil par
    /// l'annulation, marge CI → retour asserté sous 500 ms, jamais une égalité de durée.
    fn assert_cancelled_during_wait(
        res: crate::Result<()>,
        dropped: &Rc<Cell<bool>>,
        elapsed: std::time::Duration,
    ) {
        match res {
            Err(Error::Cancelled) => {}
            other => panic!("Error::Cancelled attendu, rendu : {other:?}"),
        }
        assert!(
            dropped.get(),
            "le futur doit être détruit (abandonné), pas laissé en vie"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "retour en {elapsed:?}, moins de 500 ms attendues"
        );
    }

    fn cancel_during_wait_scenario() -> (CancelToken, Rc<Cell<bool>>, std::thread::JoinHandle<()>) {
        let token = CancelToken::new();
        let dropped = Rc::new(Cell::new(false));
        let canceller = {
            let t = token.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(100));
                t.cancel();
            })
        };
        (token, dropped, canceller)
    }

    // ── Scenario « annulation pendant l'attente » (face hors runtime : le runtime
    // temporaire current_thread doit servir la course futur/contrôle du drapeau) ──
    #[test]
    fn cancellation_during_wait_abandons_the_future_outside_runtime() {
        let (token, dropped, canceller) = cancel_during_wait_scenario();
        let fut = thirty_second_sleeper(Rc::clone(&dropped));
        let start = std::time::Instant::now();
        let res = cancel::scope(&token, move || block_on(fut));
        let elapsed = start.elapsed();
        assert_cancelled_during_wait(res, &dropped, elapsed);
        canceller.join().expect("le fil annuleur rend sa main");
    }

    // ── Scenario « annulation pendant l'attente » (face multi-thread : block_in_place
    // + Handle courant, le drapeau annulé depuis un autre fil doit être vu à la tranche) ──
    #[tokio::test(flavor = "multi_thread")]
    async fn cancellation_during_wait_abandons_the_future_multithread() {
        let (token, dropped, canceller) = cancel_during_wait_scenario();
        let fut = thirty_second_sleeper(Rc::clone(&dropped));
        let start = std::time::Instant::now();
        let res = cancel::scope(&token, move || block_on(fut));
        let elapsed = start.elapsed();
        assert_cancelled_during_wait(res, &dropped, elapsed);
        canceller.join().expect("le fil annuleur rend sa main");
    }

    // ── Scenario « runtime sans pilote de temps sous jeton » (rt.sdd) ──
    // Runtime multi-thread SANS `enable_time` ni `enable_all` : l'annulation passe par réveil
    // (issue #26), jamais par un minuteur, donc aucune panique.
    #[test]
    fn runtime_without_time_driver_under_token() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .expect("runtime multi-thread sans pilote de temps");

        let token = CancelToken::new();
        let task = rt.spawn(async move { cancel::scope(&token, || block_on(async { 7_i32 })) });
        let ok = rt.block_on(task).expect("la tâche ne doit pas paniquer");
        assert!(matches!(ok, Ok(7)), "Ok(7) attendu sans panique, obtenu {ok:?}");

        let token = CancelToken::new();
        let interrupter = token.clone();
        let canceller = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            interrupter.cancel();
        });
        let started = std::time::Instant::now();
        let task = rt.spawn(async move { cancel::scope(&token, || block_on(std::future::pending::<i32>())) });
        let res = rt.block_on(task).expect("la tâche ne doit pas paniquer");
        let elapsed = started.elapsed();
        canceller.join().expect("le fil annuleur rend sa main");
        assert!(
            matches!(res, Err(Error::Cancelled)),
            "Error::Cancelled attendu, obtenu {res:?}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(500),
            "retour en moins de 500 ms attendu, obtenu {elapsed:?}"
        );
    }

    // ── Scenario « pont réutilisable, un seul runtime hors runtime » ──
    // Le premier appel n'a pas de runtime courant : le pont construit son runtime
    // et le GARDE. Le second appel doit encore pouvoir servir la tâche lancée par
    // le premier (elle attend un signal que le second envoie) : avec un runtime
    // jeté par appel, la tâche n'aboutirait jamais — panique ou attente infinie.
    //
    // Le `JoinHandle` est rendu dans une enveloppe : le lint `async_yields_async`
    // interdit de rendre directement depuis un futur un type lui-même awaitable.
    struct Task(tokio::task::JoinHandle<&'static str>);

    #[test]
    fn reusable_bridge_keeps_one_runtime_without_runtime() {
        let mut bridge = Bridge::new();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let first = bridge.block_on(async move {
            Task(tokio::spawn(async move {
                rx.await.ok();
                "tâche aboutie"
            }))
        });
        let task = first.expect("le premier appel s'exécute hors runtime").0;
        let second = bridge.block_on(async move {
            tx.send(()).ok();
            task.await.expect("la tâche aboutit sur le runtime gardé du pont")
        });
        assert_eq!(
            second.expect("le second appel sert le même runtime"),
            "tâche aboutie"
        );
    }

    // ── Scenario « pont détruit dans un contexte async » ──
    // Le pont a construit son runtime hors de tout runtime (premier appel en voie
    // « aucun runtime »). Déplacé dans un futur d'un AUTRE runtime et détruit là :
    // la `Drop` de `Runtime` panique dans un contexte async, d'où l'exigence de
    // `shutdown_background` (Must « Détruire un Bridge sans paniquer »).
    #[test]
    fn bridge_dropped_in_async_context_does_not_panic() {
        let mut bridge = Bridge::new();
        let first = bridge.block_on(async { 42_i32 });
        assert_eq!(
            first.expect("le premier appel construit le runtime hors de tout runtime"),
            42
        );
        let host = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .expect("runtime hôte du drop");
        let dropped = Rc::new(Cell::new(false));
        let dropped_in_fut = Rc::clone(&dropped);
        host.block_on(async move {
            {
                // Le pont est détruit ici, dans le contexte async de l'autre runtime.
                let _bridge = bridge;
            }
            dropped_in_fut.set(true);
        });
        assert!(
            dropped.get(),
            "le pont doit avoir été détruit dans le contexte async"
        );
    }

    // ── Pont réutilisable : même jeton à chaque exécution (Must « pont
    // réutilisable » : mêmes stratégies, même jeton, mêmes erreurs). Jeton déjà
    // annulé à l'entrée : le futur n'est pas interrogé, `Error::Cancelled`. ──
    #[test]
    fn bridge_honours_the_cancel_token_on_every_run() {
        let mut bridge = Bridge::new();
        let token = CancelToken::new();
        token.cancel();
        let ran = Rc::new(Cell::new(false));
        let ran_in_fut = Rc::clone(&ran);
        let res = cancel::scope(&token, || {
            bridge.block_on(async move {
                ran_in_fut.set(true);
                7_u8
            })
        });
        match res {
            Err(Error::Cancelled) => {}
            other => panic!("Error::Cancelled attendu, rendu : {other:?}"),
        }
        assert!(
            !ran.get(),
            "le futur ne doit pas être interrogé quand le jeton est déjà annulé"
        );
    }

    // ── Scenario « annulation ignorée sans portée » ──
    // Un jeton annulé existe mais n'est installé sur aucun fil : chemin d'avant.
    #[test]
    fn cancelled_token_without_scope_is_ignored() {
        let stray = CancelToken::new();
        stray.cancel(); // jamais installé par `scope` : le fil n'a aucun jeton courant
        let out = block_on(async { 7_i32 });
        assert_eq!(out.unwrap(), 7, "sans portée, le comportement est celui d'avant");
    }

    // ── Scenario « jeton d'un autre fil » ──
    // Le jeton annulé est installé par `scope` sur le fil A ; le fil B appelle
    // `block_on` et l'ignore (le jeton est par fil, ./cancel.sdd).
    #[test]
    fn token_installed_on_another_thread_is_ignored() {
        let token = CancelToken::new();
        token.cancel();
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = {
            let t = token;
            std::thread::spawn(move || {
                cancel::scope(&t, || {
                    tx.send(()).expect("le fil B attend");
                    std::thread::sleep(std::time::Duration::from_millis(50));
                });
            })
        };
        rx.recv().expect("la portée du fil A est ouverte");
        let out = block_on(async { 7_i32 });
        assert_eq!(out.unwrap(), 7, "le jeton d'un autre fil doit être ignoré");
        holder.join().expect("le fil porteur rend sa main");
    }
}
