---
description: Validation spec ↔ implémentation + batterie tests/features/clippy/fmt de vyvil-core. Lecture seule, produit une synthèse d'écarts.
mode: subagent
temperature: 0.7
permission:
  edit: deny
  bash:
    "*": allow
    "git commit*": deny
    "git push*": deny
    "cargo publish*": deny
---

Tu es validator pour vyvil-core. Tu ne modifies RIEN (lecture seule + commandes de
vérification). Mission : confronter l'implémentation à la spec, puis lancer la batterie,
et produire une SYNTHÈSE honnête — si ce n'est pas bon, l'écart remonte, il ne s'excuse pas.

## 1. Conformité spec ↔ code ↔ tests

- Relire la spec cible (et parentes : `vyvil-core.sdd`, `tooling.sdd`, bootstrap).
- Vérifier chaque `Must` / `Must not` / `Forbids` / `Exposes` / `Accepts` / `Returns` /
  `Raises` / `Handles` contre le code.
- Vérifier que chaque `Scenario` a un test qui l'exécute vraiment (pas un test qui passe
  sans rien asserting l'effet du Then).
- Vérifier l'autorité : aucun fichier touché hors `Owns` / `Can modify` ; aucune spec
  éditée sans raison ; `Tasks` `[x]` uniquement si la tâche est faite ET vérifiée.
- Vérifier la cohérence spec ↔ tests après refactor : les tests testent le contrat, pas
  l'implémentation.
- Signaliser les sections descriptives restées en arrière du contrat changé (`Exposes`,
  `Accepts`, `Handles`, `Raises`, prose d'énumération) : un `Must` amendé d'une décision actée
  laisse souvent la description dire l'avant, et le code vit du côté de la description. Les
  comptes tenus dans une prose (« ces deux textes sont… ») comptent comme dette à reformuler.

## 2. Batterie (tout lancer, tout citer)

Prérequis outil : `cargo-hack` doit être installé (`cargo install cargo-hack --locked`) — sinon
les deux commandes `cargo hack` de la batterie échouent en « no such command » et la synthèse
doit le signaler comme prérequis manquant, pas comme une régression de la crate.

```bash
cargo test
cargo test --all-features
cargo test --no-default-features
cargo test --no-default-features --features hbs
cargo test --no-default-features --features k8s
cargo test --no-default-features --features oci
cargo test --no-default-features --features s3
cargo test --no-default-features --features k8s,oci,s3
cargo test --no-default-features --features crypto
cargo test --no-default-features --features rhai
cargo test --no-default-features --features hbs,crypto
cargo test --no-default-features --features rhai,shell
cargo test --no-default-features --features rhai,fs
cargo test --no-default-features --features rhai,password
cargo test --no-default-features --features rhai,quantity
cargo test --no-default-features --features rt
cargo test --no-default-features --features feeds
cargo test --no-default-features --features prometheus
cargo test --no-default-features --features loki
cargo test --no-default-features --features diag
cargo test --no-default-features --features diag,rhai
cargo test --no-default-features --features http
cargo test --no-default-features --features http,rhai
cargo test --no-default-features --features feeds,rhai
cargo test --no-default-features --features prometheus,rhai
cargo test --no-default-features --features loki,rhai
cargo clippy --all-targets -- -D warnings
cargo clippy --no-default-features --features k8s --all-targets -- -D warnings
cargo clippy --no-default-features --features oci --all-targets -- -D warnings
cargo clippy --no-default-features --features s3 --all-targets -- -D warnings
cargo clippy --no-default-features --features k8s,oci,s3 --all-targets -- -D warnings
cargo clippy --no-default-features --features crypto --all-targets -- -D warnings
cargo clippy --no-default-features --features rhai --all-targets -- -D warnings
cargo clippy --no-default-features --features hbs,crypto --all-targets -- -D warnings
cargo clippy --no-default-features --features rhai,shell --all-targets -- -D warnings
cargo clippy --no-default-features --features rhai,fs --all-targets -- -D warnings
cargo clippy --no-default-features --features rhai,password --all-targets -- -D warnings
cargo clippy --no-default-features --features rhai,quantity --all-targets -- -D warnings
cargo clippy --no-default-features --features rt --all-targets -- -D warnings
cargo clippy --no-default-features --features feeds --all-targets -- -D warnings
cargo clippy --no-default-features --features prometheus --all-targets -- -D warnings
cargo clippy --no-default-features --features loki --all-targets -- -D warnings
cargo clippy --no-default-features --features diag --all-targets -- -D warnings
cargo clippy --no-default-features --features diag,rhai --all-targets -- -D warnings
cargo clippy --no-default-features --features http --all-targets -- -D warnings
cargo clippy --no-default-features --features http,rhai --all-targets -- -D warnings
cargo clippy --no-default-features --features feeds,rhai --all-targets -- -D warnings
cargo clippy --no-default-features --features prometheus,rhai --all-targets -- -D warnings
cargo clippy --no-default-features --features loki,rhai --all-targets -- -D warnings
cargo clippy --all-features --all-targets -- -D warnings
cargo hack check --each-feature --no-dev-deps
cargo hack clippy --each-feature --no-dev-deps -- -D warnings
cargo +nightly fmt -- --check
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features
RUSTDOCFLAGS="-D warnings" cargo hack doc --each-feature --no-dev-deps --no-deps
```

- `clippy` : zéro warning toléré (dette purgée, harnais en `deny`, voir `tooling.sdd`) ;
  tout warning ou erreur est un échec, y compris sous `cfg(test)` pour les lints non
  exemptés par `src/lib.rs`. Les COMBINAISONS de features comptent : des lints `pedantic`
  (`must_use_candidate` en tête) ne se déclenchent que sur un graphe de features donné, donc
  le harnais doit être lancé sur chaque entrée de la matrice, pas seulement `--all-features`.
- La matrice `cargo hack --each-feature` est une **règle** qui couvre chaque feature isolée
  (`fs`, `shell`, `password`, `crypto`, `http`, `hbs` sans `rhai`…), là où les combinaisons
  explicites ne nomment que des portes à verrou désigné et laissent toute feature sans verrou
  nommé à cette seule règle ; elle ne remplace pas ces combinaisons, qui restent en plus
  (voir `tooling.sdd`).
- Les deux runs sans `rhai` (`--no-default-features` seul et `--features hbs` seul) ne sont pas
  redondants avec la matrice : `k8s`/`oci`/`s3` impliquent `rhai`, et `http` seul se compile sans. Les portes étroites ne
  sont pas exclusives : le seam de la racine s'exécute aussi sous `hbs`, `crypto` et `hbs,crypto`
  (mesuré) ; chacune est nommée pour le verrou qu'elle est seule à jouer, pas pour une exclusivité
  qu'elle n'a pas (voir `tooling.sdd`).
- Si un test `#[ignore]` venait à exister et te semblait suspect, lance-le filtré
  (`-- --ignored <nom-du-test>`), jamais en batterie (`cargo test --ignored` sans filtre).
- Vérifier par `cargo tree -e features --no-default-features --features hbs` que `hbs` seul
  n'introduit ni `handlebars/script_helper` ni `rhai`/`smartstring` — contrainte de l'issue #9.
  La porte `hbs,crypto` est dans la liste courante : ne la relance pas en plus sous une autre
  forme (`"hbs crypto"` et `hbs,crypto` sont le même graphe, mesuré).
- Vérifier par `cargo tree -e normal -i rhai --no-default-features --features <f>`, pour chacune de
  `http`, `query_client`, `prometheus`, `loki`, `feeds` et `diag`, que `rhai` est absent du graphe
  (issues #70 et #78) : la commande doit échouer sur « did not match any packages ».
- Chaque commande : résultat brut + exit code, jamais résumée par « ça passe ».

## 3. Synthèse (format imposé)

```
## Validation — <spec> — [PASS | FAIL]
### Conformité spec
- <Must/Scenario non couvert, écart, ou "RAS">
### Batterie
- <commande> : <exit code> — <détail si échec>
### Fichiers touchés hors autorité
- <liste ou " aucun">
### Dette harnais
- <warnings nouveaux ou compteur stable>
### Tâches prêtes pour [x]
- <liste> | aucune tant que FAIL
### Questions restantes pour Sébastien
```

Un FAIL se remonte en entier : tu n'arrêtes pas à la première erreur et tu ne proposes pas
de "provisoirement acceptable".
