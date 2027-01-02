# Changelog

All notable changes to `vynil-core` are documented here. The crate is pre-1.0: minor versions
may break the public API, and every breaking change is listed explicitly.

## 0.12.0 (unreleased)

A breaking release: the protocol connectors removed from the crate.

### Added

- **`rt::Bridge`** (#92, #94): the reusable public async → sync bridge — same strategies,
  same cancellation token and same errors as `rt::block_on`, but its temporary runtime is built
  on the first execution and kept until the bridge is dropped, so the connection and the timer
  of an exchange stay bound to the runtime that issued the request. `rt::block_on` is now its
  single-use employment: one implementation of the strategies.

### Removed

- The `query_client`, `prometheus`, `loki` and `feeds` modules are removed, along with their
  features (`query_client`, `prometheus`, `loki`, `feeds`), their mocks (`feeds_mock`,
  `prometheus_mock`, `loki_mock`), their stable error codes (`QUERY-001` … `QUERY-009`,
  `FEED-001`, `FEED-002`) and the error variants `Error::Query`, `Error::FeedInvalid` and
  `Error::FeedCursor`. They live on in
  [miryad-connectors](https://github.com/miryad-org/miryad-connectors).

### Fixed

- The `http` module never writes a full URL anymore (#93): every log it emits and every error
  message it builds (`Error::ReqwestError` and `HTTP-GET-YAML-001` included) carries the
  expurgated URL — scheme, host, port and path, without query, fragment or userinfo; an URL
  that cannot be parsed, or without a host, is replaced by `<unparseable url>`. The request
  sent is unchanged.

## 0.11.0

A breaking release: the `diag` errors (#81), `k8s` for Rust code building or destructuring
`K8sGeneric` (#79), and the features `http`, `prometheus`, `loki` and `feeds` no longer implying
`rhai` (#78).

### Added

- **`k8s` over a host-provided client** (#79): `k8s::K8sContext` and `k8s::k8s_module_with(context)`,
  the same functions as `k8s_module()` bound to one `kube::Client`, with its own discovery cache, no
  fallback to the process-wide providers, and no label or owner reference unless set. The existing
  global entries are unchanged.

### Breaking

- `http`, `query_client`, `prometheus`, `loki` and `feeds` no longer imply `rhai`: their Rust clients
  build without the script engine. **A consumer with `default-features = false` that uses their script
  face (modules, registrars, `rhai_*` methods, mocks), or got `engine::Script` and the other Rhai
  bindings only through one of these features, must now enable `rhai` as well.** Nothing changes
  with the default features.
- `k8s::K8sGeneric` carries its context in a private field: it can no longer be built with a struct
  literal, nor exhaustively destructured, outside the crate.

- `diag::DiagError::Unreachable` is now `Unreachable { cause: String }`: the `Display` of the deepest
  source of the transport error (`authentication failed` for a kube authentication error,
  `details withheld` for a text holding an URL). A TLS name mismatch still names the server host. Its message becomes `DIAGC-004 diagnostic source unreachable: {cause}`.
- `diag::DiagError::BadResponse(String)` is now `BadResponse { status: Option<u16>, message: String }`.
  Its message is unchanged.
- `diag::DiagError` is now `#[non_exhaustive]`.

### Fixed

- `QueryClient` (`prometheus` and `loki` connectors) now bounds the wait for the response: its
  `timeout` is an absolute deadline posed before the send, so a silent server fails with `Timeout` at
  the deadline instead of after the non-configurable client timeout of `RestClient` (#90).

## 0.10.3

A feature release, additive: one new off-by-default feature. No existing public API changes.

### Added

- **Feature `diag`** (#70, off by default; implies `rt`; the Rhai host module and the mock additionally need `rhai`): a read client of the vynil
  instances diagnostic API (the aggregated apiserver `admin.vynil.solidite.fr/v1`, `GET` only), on the
  `loki` / `prometheus` pattern — the host provides the identity, the script only queries.
  - `diag::DiagClient::get_item(kind, namespace, name, item)` (async, Rust first) over the
    `kube::Client` the host hands over; the core never touches authentication. Arguments are validated
    locally before any request (closed lists for `kind` and `item`, DNS-1123 for `namespace` and
    `name`), the response is read as a bounded stream (`DiagConfig::max_bytes`, `truncated` never
    silent, the end of a log kept by default) and exposed as `DiagResponse` with a structured `data`
    view for JSON and YAML.
  - Typed errors with stable codes, in two families: `DIAG-001`…`DIAG-007` and `DIAG-500` (the
    diagnostic server, code kept) and `DIAGC-001`…`DIAGC-006` (the client, before the server), told
    apart by the response body and never by the status alone. No message carries a token, a URL or the
    `Display` of a `kube::Error`. Surfaced as the new gated variant `Error::Diag(DiagError)`.
  - `diag::bearer_client(base, token)` for the "user token" case: builds a client on a base
    `kube::Config` whose whole `auth_info` is replaced by the token and whose `headers` are emptied
    (they can carry an identity), with `default_retry` turned off on the copy. A per-request
    `Authorization` header is deliberately not offered: kube's auth layer overwrites it.
  - The host module `diag::diag_module(client)` (one function, `get_item`, no access to the client or
    its configuration) and the fixture-driven double `diag_mock::diag_mock_module(fixtures)`.
  - Two constraints on the host: kube retries 429/503/504 by default (a persistent 503 then surfaces as
    `Timeout`; set `default_retry = false` to obtain `Unavailable`), and `kube::Client::try_from` needs a
    process-level rustls provider when several are compiled.

## 0.10.2

A security release: dependency floors raised past four RustSec advisories. No public API change.

### Security

- `kube` 4.2.1 or later (RUSTSEC-2026-0600: the `openssl-tls` connector, which `vynil-core` does not
  enable but a consumer's feature unification could, trusted OpenSSL's default CA store in addition to
  the cluster CA).
- `url` 2.5.9 or later (RUSTSEC-2026-0592: stack overflow in `Url::origin()` on nested `blob:` URLs).
- `serde_json` 1.0.157 or later (RUSTSEC-2026-0650: stack overflow when parsing untrusted input;
  RUSTSEC-2026-0649: `RawValue` deserialized from a `Map` skipped JSON validation).

## 0.10.1

A fix release for the `feeds` feature.

### Fixed

- **Feature `feeds` with `feed-rs` 3.1**: 0.10.0 declared `feed-rs = "3.0"`, so a consumer whose
  resolution picked `feed-rs` 3.1.0 could not compile the feature (`E0599`: `timestamp_millis` not found on
  `jiff::zoned::ZonedDateTime`). From 3.1 the dates of an entry are `jiff` dates, not `chrono` ones; the
  entry's `published` and `updated` are read through `.timestamp().as_millisecond()` on a reference.
  The observable contract is unchanged: both stay `i64` milliseconds UTC.

### Changed

- The `feeds` feature now requires `feed-rs` 3.1 or later (`version = "3.1"`).

## 0.10.0

The protocol-client release: fixture-driven module twins for the test doubles, three new
features — `feeds`, `prometheus` and `loki` — each designed Rust first (an async Rust client, the
script module being a thin synchronous projection of it), a Rust client for S3 object stores
(`S3Store`, for building a file store), and dependency bumps closing a run of RustSec advisories.

### Added

- **Module twins of the test doubles** (#47): `http_mock::httpmock_module(mocks)`,
  `k8s_mock::k8s_mock_module(arced_mocks, created)` and `oci_mock::oci_mock_module()`, twins of the
  three `*_rhai_register`, registrable through `Engine::register_static_module` with the same
  names and semantics as their registrars.
- **Feature `feeds`** (#56, off by default): RSS/Atom feed reading. `feeds::feed_read(url, since)`
  is stateless; `feeds::feed_poll(url, cursor)` reads through an opaque, versioned cursor the
  caller persists as-is, with conditional fetches (ETag, Last-Modified) and new-entry detection.
  Fetches go through `http::RestClient`, parsing through `feed-rs`. With the module twin
  `feeds::feeds_module()` and the fixture-driven double `feeds_mock::feeds_mock_module(fixtures)`.
- **Features `prometheus` and `loki`** (#57, off by default): two independent read connectors,
  each a HOST module over the shared `query_client` kernel — the host builds a configured
  `query_client::QueryClient` and registers `prometheus::prometheus_module(client)` or
  `loki::loki_module(client)` under the name it chooses; the script never sees a URL, a tenant or
  a token. Prometheus exposes `query(expr, time)` and `query_range(expr, start, end, step)`, Loki
  `query_range(expr, start, end, limit, direction)`. Fixture-driven doubles:
  `prometheus_mock::prometheus_mock_module(fixtures)` and `loki_mock::loki_mock_module(fixtures)`.
- **New gated error variants**: `Error::FeedInvalid` (Display code `FEED-001`) and
  `Error::FeedCursor` (`FEED-002`) under `feeds`, and `Error::Query(QueryError)` under
  `query_client` (pulled in by `prometheus`/`loki`), whose Display carries a stable code
  `QUERY-001`…`QUERY-009` and never a token or a credential-bearing URL.
- **Rust clients, async-first**: `feeds::FeedClient` (`read`, `poll`; truly async),
  `prometheus::PrometheusClient` (`query`, `query_range`) and `loki::LokiClient` (`query_range`,
  with `loki::Direction`) — async facades over the synchronous streaming kernel (they need a
  multi-thread tokio runtime; a truly async kernel is future work) — and
  `http::RestClient::http_get_async`, the async `GET` the feed client is built on.
  The `query_client` kernel (`QueryClient`, `QueryClientConfig`, `QueryError`) is a public,
  shared type set, not an internal detail.
- **`s3::S3Store`**, a Rust client for S3-compatible stores built from `s3::S3Config`, meant as a
  base for file stores: `get`, `get_range`, `get_stream`, `put`, `put_stream` (multipart),
  `put_if` (conditional write, `S3Condition`), `head`, `delete` and `list`, with keys relative to
  a store prefix (raw UTF-8 keys, stored as given; empty segments dropped; `.`/`..` segments and
  ASCII control characters refused) and `S3Store::from_object_store` to test against an in-memory store. The `s3`
  module re-exports `object_store` and `bytes` so consumers share the crate's versions. The Rhai
  helpers `s3_get_yaml` and `s3_list_keys` are unchanged and are not a projection of `S3Store`.
- **Typed S3 errors** (feature `s3`): `Error::S3(S3Error)`, with the stable codes `S3-001`
  (not found), `S3-002` (already exists), `S3-003` (precondition failed) and `S3-004` (backend).

### Changed

- Dependencies, closing RustSec advisories: `object_store` 0.11 → 0.14.2 drops `quick-xml` 0.37.5
  (#50, #51); `oci-client` 0.15 → 0.18.0 drops `jwt` (#53); `httpmock` 0.7 → 0.9.0 (dev-dependency)
  drops `async-std` and `pin-utils` (#52, #54). RUSTSEC-2026-0249 `smartstring` (#55) stays open
  by decision: `rhai` 1.27 pulls the crate itself, so it is not fixable from here.
- The documentation examples `vynil-core = ...` now show `0.10`.

### Breaking changes

- **`Error` gains variants** — and it is not `#[non_exhaustive]`, so a `match` on `Error` without a
  wildcard arm stops compiling until the arm is added. Each new variant exists only when its feature
  is enabled: `Error::S3` (feature `s3`, existing), `Error::Query` (feature `query_client`, pulled in
  by the new `prometheus` and `loki`), `Error::FeedInvalid` and `Error::FeedCursor` (the new
  feature `feeds`). A consumer that enables none of these features sees no change.
- Nothing else breaks: no public signature is removed or changed, no item of the test doubles
  (`http_mock`, `k8s_mock`, `oci_mock`) is removed, and the two Rhai helpers `s3_get_yaml` and
  `s3_list_keys` keep their exact behaviour, key handling included. The `oci-client` 0.15 → 0.18
  bump re-exports the same `OciRegistryAuth` (`RegistryAuth` is identical in both versions), and
  `reqwest` stays on 0.12 for `RestClient`. Error *texts* coming from `object_store` and `oci-client`
  may differ.
- **Migrating**: from 0.9.1, no source change is needed unless a `match` on `Error` is exhaustive
  while `s3` is enabled. From 0.8.x, read the breaking changes of 0.9.0 and 0.9.1 below first.

## 0.9.1

A consolidation of the 0.9.0 surface: the Rhai registrars are regrouped by domain into a
catalogue, and a few functions are added. No consumer of 0.9.0 existed, so the regrouping is
published as-is; the breaking changes are listed below.

### Added

- **`regex_is_match(pattern, text)`** in the `core` module: unanchored match with the syntax of
  the `regex` crate, linear-time. An invalid pattern is a script error.
- **Feature `quantity`** (off by default): `cpu_millis_of` (millicores) and `memory_bytes_of`
  (bytes), for Kubernetes resource quantities — the whole quantity grammar (sign, decimal and
  exponent forms, `n u m k M G T P E` and `Ki`…`Ei` suffixes). Rounding is away from zero; `()`
  is returned outside the grammar or on overflow. In Rust: `quantity::cpu_millis_of` and
  `quantity::memory_bytes_of`, returning `Option<i64>`.
- **`ReadMethod::Post`**: `RestClient::obj_read` can read with a `POST` with an empty body, on the
  same path and with the same headers as `Get`; the response is handled as for `Get`.
- **`json_subset(observed, wanted)` and `json_equal(observed, wanted)`** in the `http` module,
  for scripts and Rust. `json_subset` ignores extra keys in `observed`; `json_equal` is strict
  equality. Both compare typed values strictly (`1`, `1.0` and `"1"` differ).
- **Module catalogue**: nine public registrars `X_rhai_register(engine)` — `core`, `host`,
  `crypto`, `password`, `semver`, `http`, `oci`, `s3`, `k8s` — each with a `X_module()` twin
  for `Engine::register_static_module`. The twins share their registrar's list of functions.

### Changed

- The module catalogue replaces the 0.9.0 grouping. `Script::new_bare` calls the `core`, `host`,
  `crypto`, `semver` registrars, plus `password` (feature `password`) and `oci` (feature `oci`);
  the set of functions it registers under the global namespace is the same as in 0.9.0, plus
  `regex_is_match` and, under `quantity`, `cpu_millis_of` and `memory_bytes_of`. The registrars
  keep the 0.9.0 global names.
- Cancellation no longer polls. `sleep` and `rt::block_on` are woken directly by
  `CancelToken::cancel()`: the 25 ms slices are gone. A consumer's runtime does not need
  `enable_all()` or `enable_time()` any more, and the "timers are disabled" panic is gone. The
  error is still `Error::Cancelled` (`CANCEL-001 operation cancelled`).
- Dependencies, with no change to the public API: `serde_yaml` 0.9 is replaced by `yaml_serde`
  0.10 (imported under the old alias); the `sha256` crate is replaced by `sha2` 0.11 and `hex`,
  with the same digest; `tar` and `flate2` are compiled only under `oci`; `regex` only under
  `rhai`; the duplicated `cpufeatures` is gone. Rhai's default features are kept.

### Breaking changes

- **Removed registrars and twins** (0.9.0 names, no consumer known): `engine::core_pure_rhai_register`,
  `core_host_rhai_register`, `core_sleep_rhai_register`, `fs_rhai_register`, `chrono_rhai_register`,
  `glob_rhai_register`, `yaml_rhai_register`, `shell_rhai_register`, `hashes_rhai_register`,
  `crypto_hashes_rhai_register`, `key_rhai_register`, `k8sgeneric_rhai_register`,
  `k8sraw_rhai_register`, `k8sworkload_rhai_register`, and their `*_module()` twins. Their
  functions are in `core`, `host`, `crypto` and `k8s`. `k8s` is registered by the single
  `k8s::k8s_rhai_register` / `k8s::k8s_module`.
- **Twin names**: the free functions of the twins are qualified only, and some are shortened
  (`semver::from`, `password::gen`, `password::gen_alphanum`, `http::new_client`,
  `http::get_yaml`, `s3::get_yaml`, `s3::list_keys`, `k8s::resource`, `k8s::new_raw`,
  `k8s::update_crd_cache`). The registrars keep the 0.9.0 global names.
- **`ReadMethod`** gains a variant, `Post`. It is not `#[non_exhaustive]`: a `match` on it without a
  wildcard arm stops compiling until the arm is added.

## 0.9.0

The composable-engine release (issues #18–#22): the always-registered core helpers are now
three public groups you can pick from, every public registrar gained a module twin, script
functions carry introspection metadata, and the blocking native calls became cancellable.

### Added

- **Public core groups** (#18): the sixteen common helpers are split into three public,
  additive registrars — `engine::core_pure_rhai_register` (`sha256`, `url_encode`,
  `to_decimal`, `base64_*`, `json_*`, `basename`, `dirname`), `engine::core_host_rhai_register`
  (`get_env`, `log_debug`/`log_info`/`log_warn`/`log_error`) and `engine::core_sleep_rhai_register`
  (`sleep`) — callable in any order on a bare `rhai::Engine::new`; `engine::fs_rhai_register`
  (feature `fs`) joins them as the public filesystem group. `Script::new_bare` registers all
  of them exactly as before.
- **Module twins** (#19): every public `*_rhai_register` has a `*_module() -> rhai::Module`
  twin with the same names and semantics, registrable through `Engine::register_static_module`
  under a name of the consumer's choosing — the four engine groups, plus `chrono`, `glob`,
  `semver`, `yaml`, `hashes`/`crypto_hashes`, `password`, `key`, `shell`, `http`, `oci`, `s3`
  and the three `k8s` sub-registrars. The test-double registrars have no twin by design.
- **Feature `metadata`** (#22): off by default, implies `rhai`. Under it, each registered
  script function carries its `///` comment and its parameter names through
  `rhai::FuncRegistration`, surfaced by `Engine::gen_fn_signatures` and
  `Engine::gen_fn_metadata_to_json` (`docComments`, named `params`, return type in script vocabulary). Registrations behave
  identically without it — documentation is pure metadata.
- **Cancellation** (#21): `cancel::CancelToken` + `cancel::scope` — a thread-local token the
  crate's blocking native calls read, completing `Engine::on_progress` (which only gets the
  hand between two script operations, never inside a native call).
- **Feature `rt`** (#23): off by default, pulls `tokio` only and does not imply `rhai`. Under
  it, the async → sync bridge `rt::block_on` is public (`vynil_core::rt::block_on`, same
  signature, same strategies and cancellation as before) for consumers that call async code
  from synchronous Rhai native functions: a multi-thread runtime is blocked on in place, a
  runtime-less thread gets a temporary `current_thread` runtime, a `current_thread` runtime
  gets an explicit error. `http`, `oci`, `s3` and `k8s` now depend on `rt` instead of `tokio`.
- **`Error::Cancelled`** (#28): a unit variant, ungated, displayed `CANCEL-001 operation
  cancelled`. `CANCEL-001` is a stable searchable identifier, frozen in the format like
  `KEY-ALGO-001` and `KEY-OPENSSL-001`. Match on the variant rather than on the text.

### Changed

- `sleep` and the async → sync bridge `rt::block_on` (used by `http`, `oci`, `s3` and `k8s`)
  now honour the thread's cancel token: they wait in 25 ms slices and return
  `Error::Cancelled` (`CANCEL-001 operation cancelled`) as soon as the token is cancelled (the
  pending future is dropped, not left running). Without an open scope the behaviour is
  unchanged. Previously the error was `Error::Other` of text `cancelled`.
- `cancel` is compiled without any feature (#23): `cancel::CancelToken` and `cancel::scope`
  are available under `--no-default-features`, as is the token read by `rt::block_on`. Only
  `sleep` stays behind `rhai`.
- The `rhai` dependency floor is raised to `1.23.3` — the oldest version exposing
  `FuncRegistration::with_comments` / `with_params_info`, verified by compiling against it.
- `HandleBars::new_restricted()` is now built from an allow-list (only helpers that cannot reach
  the host are registered) instead of removing six helpers from `new()`: a host helper added
  upstream, such as `http_get` / `gitignore_io`, is never registered. The registered set is
  unchanged, and consumers no longer need an exclusion list of their own (#27).

No behaviour change for consumers that only call `Script::new_bare` (vynil, kuberest): the
same names with the same semantics are registered, and the frozen order of the new public
groups (pure, host, waiting) is what `new_bare` always applied.

## 0.8.0

First release since `0.7.7`. Mostly a hardening release: the code base was reviewed module by
module against a written contract (`*.sdd` specs), every documented behaviour now has a test,
and the strict clippy harness (`pedantic`, `cargo`, no `unwrap`/`expect`/`panic`) is enforced
on every feature combination.

### Added

- `HandleBars::new_restricted()`: same engine as `HandleBars::new()` without the helpers that
  touch the host (`read_to_str`, `env_var`, `canonicalize`, `parent`, `file_name`,
  `extension`). Intended for templates fed by untrusted data (#13).

### Breaking changes

- **bcrypt**: `bcrypt_hash` (Rust, Rhai and the Handlebars helper) now refuses inputs of
  72 bytes or more instead of silently truncating them; the longest accepted input is 71
  bytes. The Handlebars helper renders an empty string on refusal, after a `warn`.
- **TLS**: `reqwest` and `oci-client` now use rustls only (`native-tls` is gone from the
  `http`, `oci`, `s3` and `k8s` graphs; OpenSSL is confined to the `crypto` feature). An
  invalid CA PEM is still an error at client construction.
- **Argon**: `Argon::new()` is fallible (`Result<Self>`) and `Default for Argon` is removed;
  entropy failures are reported instead of panicking.
- **k8s**: `K8sGeneric::new` and `new_api_version` return `crate::Result<Self>`; the three
  Rhai `k8s_resource` constructors return a Rhai error instead of panicking. An empty
  namespace is now treated as absent.
- **chrono**: `format` returns `crate::Result<String>` (Rhai: a script error) instead of
  panicking on an invalid pattern.
- **hbs**: the `core_helpers::*` structs are no longer public (`CORE_HBS_HELPERS` stays).
- **hbs_json**: `sort_toml_map` is removed.
- **yaml**: `yaml_decode_multi` no longer ignores documents of 5 characters or fewer; an empty
  document decodes to the unit value.
- **Error values**: `Error::UnsupportedKeyAlgorithm` carries the algorithm with its original
  case; `oci` errors are typed (missing push digest, scalar-only annotations, `cosign` not
  found, malformed docker auth).

### Fixed

- `gen_password`/`generate` refuse lengths above 4096 and no longer overflow on the sum of the
  class minima (a panic could cross the Rhai boundary).
- `semver` mutators clear build metadata; the manual comparator ignores the cosmetic `v`
  prefix consistently for equality, ordering and hashing.
- `http`: header names are case-insensitive in `add_header`, `http_get_yaml` is faithful to
  its input, a real `HEAD` is issued, `rhai_*` failures are hard errors.
- `oci`: `list_tags` is paginated (pages of 1000).
- `k8s`: `ownerReferences` are de-duplicated by `uid` only, the discovery warning states the
  real 60 s timeout.

### Internal

- The `http`, `oci`, `k8s` and `s3` handlers share one private panic-free async → sync
  bridge instead of ad-hoc `block_in_place` calls.

### Tooling

- CI matrix now covers `crypto`, `rhai`, `hbs,crypto`, `rhai,shell`, `rhai,fs`,
  `rhai,password` and `cargo hack --each-feature`; rustdoc lints are a gate.
- Toolchain pinned to stable 1.99.0.

### Not in this release

Dependabot bumps of `oci-client` (0.18), `object_store` (0.14), `toml` (1.x), `kube` (4.x) and
`k8s-openapi` (0.28) are deferred to the next release.
