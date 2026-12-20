# PLAN

Tâches déléguées à l'agent `task-builder`, une à la fois, dans l'ordre. Chaque tâche donne un objectif,
les fichiers à toucher, un test qui doit passer et le modèle à utiliser. Jamais de code ici.
Règles d'orchestration : voir « Orchestration » dans `CLAUDE.md`.

Un `cargo test` filtré qui ne trouve aucun test réussit quand même : les done tests vérifient donc
« 1 passed ».

Format (les clés sont lues par un hook de démarrage, les garder telles quelles) :

```
- [ ] **Tn · Titre**
  - Goal: une phrase
  - Files: `chemin/exact`, `autre/chemin`
  - Done test: `commande qui doit réussir`
  - Model: sonnet | opus | haiku
  - Security review: oui | non
```

## Reste de la spec macguard (docs/ACCEPTANCE.md, docs/AUDIT-2026-12.md)

- [ ] **T1 · Décharger le moteur « en process » inactif (PERF-4)**
  - Goal: Le moteur chargé dans le daemon root pour les fichiers root illisibles par le worker est libéré après `scan.clamd_idle_minutes` sans usage, comme clamd, et rechargé à la demande.
  - Files: `crates/pb-daemon/src/scanworker/client.rs`, `docs/AUDIT-2026-12.md`
  - Done test: `cargo test -p pb-daemon --lib scanworker::client::tests::inproc_engine_unloads_when_idle -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [ ] **T2 · Resserrer `mach-lookup` dans le profil Seatbelt du worker**
  - Goal: Remplacer `(allow mach-lookup)` + liste de refus par une liste d'autorisation des services réellement utilisés par codesign, pkgutil, spctl et Security, établie à partir du journal Sandbox d'une analyse DMG / PKG sur le Mac de Q.
  - Files: `crates/pb-daemon/src/scanworker/sandbox.rs`, `docs/ACCEPTANCE.md`
  - Done test: `cargo test -p pb-daemon --lib scanworker::sandbox::tests::worker_profile_allows_only_listed_mach_services -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'` (puis, sur macOS : `cargo test -p pb-daemon --test scan_worker_sandbox`)
  - Model: opus
  - Security review: oui
  - Bloqué par : la sortie de `log show --last 10m --predicate 'sender == "Sandbox"' | grep parabellumd` pendant une analyse DMG / PKG, à fournir par Q.
