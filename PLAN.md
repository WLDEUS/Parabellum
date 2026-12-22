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

## Interface alignée sur macOS Sequoia

- [x] **T30 · Socle visuel natif**
  - Goal: Les composants communs, la barre latérale et le menu de l'app suivent le style de macOS Sequoia (couleur d'accentuation du système, police système, fonds et groupes comme dans Réglages Système, sélection native) au lieu du décor maison.
  - Files: `app/Sources/Parabellum/Design.swift`, `app/Sources/Parabellum/ParabellumApp.swift`, `app/Sources/Parabellum/Views/CommonViews.swift`, `app/Sources/Parabellum/Views/MainWindowView.swift`, `app/Sources/Parabellum/Views/MenuBarContentView.swift`, `app/Localization/en.lproj/Localizable.strings`
  - Done test: `! grep -rnE 'AuroraBackground|auroraBackground|BrandButtonStyle|design: \.(rounded|serif)' app/Sources/Parabellum/Design.swift app/Sources/Parabellum/ParabellumApp.swift app/Sources/Parabellum/Views/CommonViews.swift app/Sources/Parabellum/Views/MainWindowView.swift app/Sources/Parabellum/Views/MenuBarContentView.swift`
  - Model: sonnet
  - Security review: non

- [x] **T31 · Écrans sur le socle natif**
  - Goal: Tous les écrans utilisent les boutons, polices, rayons et champs de recherche natifs du socle T30, sans style maison restant (le PDF du rapport garde sa mise en page).
  - Files: `app/Sources/Parabellum/Views/DashboardView.swift`, `app/Sources/Parabellum/Views/LanView.swift`, `app/Sources/Parabellum/Views/PermissionsView.swift`, `app/Sources/Parabellum/Views/VaultView.swift`, `app/Sources/Parabellum/Views/CleaningView.swift`, `app/Sources/Parabellum/Views/IntelligenceView.swift`, `app/Sources/Parabellum/Views/TravelViews.swift`, `app/Sources/Parabellum/Views/ReportView.swift`, `app/Sources/Parabellum/Views/ReportCharts.swift`, `app/Sources/Parabellum/Views/ScanView.swift`, `app/Sources/Parabellum/Views/PrivacyToolsViews.swift`, `app/Sources/Parabellum/Design.swift` (retrait de `glassCapsule`), `app/Localization/en.lproj/Localizable.strings`
  - Done test: `! grep -rnE 'buttonStyle\(\.brand\)|design: \.rounded|Brand\.gradient|cornerRadius: (1[1-9]|2[0-9])' app/Sources/Parabellum/Views --include='*.swift' --exclude=ReportPDF.swift && ! grep -rn glassCapsule app/Sources`
  - Model: sonnet
  - Security review: non

- [x] **T32 · Défauts de mise en page vus sur le Mac**
  - Goal: L'écran Analyse occupe toute la largeur avec ses boutons lisibles, les dossiers surveillés des Réglages n'affichent plus un faux libellé, le mode Voyage date son activation et les tuiles de chiffres d'une même rangée ont la même hauteur.
  - Files: `app/Sources/Parabellum/Views/ScanView.swift`, `app/Sources/Parabellum/Views/CommonViews.swift`, `app/Sources/Parabellum/Views/TravelViews.swift`, `app/Sources/Parabellum/Design.swift`, `app/Localization/en.lproj/Localizable.strings`
  - Done test: `grep -q 'reservesSpace: true' app/Sources/Parabellum/Design.swift && ! grep -q 'TextField(placeholder, text' app/Sources/Parabellum/Views/CommonViews.swift && grep -q 'maxWidth: .infinity, minHeight: 280' app/Sources/Parabellum/Views/ScanView.swift && ! grep -n 'PBFormat.time(since)' app/Sources/Parabellum/Views/TravelViews.swift`
  - Model: sonnet
  - Security review: non

- [ ] **T33 · Textes français restants dans l'interface anglaise**
  - Goal: Tout texte écrit dans l'app (hors messages du daemon) est traduit en anglais, y compris les mots isolés passés comme `String` que le contrôle de langue ne repère pas.
  - Files: `app/Sources/Parabellum/`, `app/Sources/ParabellumKit/`, `app/Localization/en.lproj/Localizable.strings`
  - Done test: `! grep -rnE '(\? |: |, |\(|return )"(Actif|Inactif|Actif \(automatique\)|Aucune|Jamais|Secteur|utilisateur|Alertes ouvertes|Persistance|Demandes|Abouties|Action requise|analyses|alertes|Tests de fuite|Ouvrir Freebox OS|Choisir…|Voir|Connexion…|Service injoignable|Chargement…|1 alerte ouverte|Base de menaces absente)"' app/Sources --include='*.swift' | grep -vE 'localized: |Text\("|Label\("|Button\("|ProgressView\("|navigationTitle\("|\.value\("' | grep .`
  - Model: sonnet
  - Security review: non

## Reste de la spec macguard (docs/ACCEPTANCE.md, docs/AUDIT-2026-12.md)

- [x] **T1 · Décharger le moteur « en process » inactif (PERF-4)**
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

## Revue de sécurité avant bêta (docs/AUDIT-2026-12-21.md, constats hauts)

- [x] **T3 · Ne jamais lancer clamscan / clamd en root (AN-1)**
  - Goal: Quand le daemon ou le worker tourne en root, clamscan et clamd ne s'exécutent jamais en root (toujours `nobody` ou l'utilisateur du worker), et sont refusés si cet abandon de privilèges est impossible.
  - Files: `crates/pb-engine/src/clamav.rs`, `crates/pb-daemon/src/clamd.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-engine --lib clamav::tests::root_never_runs_clamscan_as_root -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T4 · Ne pas croire les refus du worker (AN-2)**
  - Goal: Le moteur en process root n'analyse que des fichiers réguliers `uid 0` réellement illisibles par le worker, ouverts sans suivre les liens, et un faux refus signale le worker comme compromis.
  - Files: `crates/pb-daemon/src/scanworker/client.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-daemon --lib scanworker::client::tests::false_refusal_is_not_scanned_as_root -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T5 · Empreinte bornée dans le repli du daemon (AN-3)**
  - Goal: Le repli par empreinte du daemon applique la politique FILE-1 (empreinte partielle au-delà de `FULL_HASH_LIMIT` ou pour un fichier creux, jamais comparée) et ne bloque pas un créneau temps réel.
  - Files: `crates/pb-daemon/src/scanworker/client.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-daemon --lib scanworker::client::tests::fallback_hash_is_bounded_for_huge_files -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T6 · Exiger le commentaire de confiance du bundle (UPD-1)**
  - Goal: Un fichier signé par la clé DB n'est installé comme bundle que si son commentaire de confiance vaut exactement `parabellum-db <version annoncée>`.
  - Files: `crates/pb-updater/src/db.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-updater --lib db::tests::bundle_with_foreign_trusted_comment_is_refused -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T7 · Formulaires RGPD : rien ne part avant « Envoyer » (FORM-1)**
  - Goal: Avec le blocage des origines non vérifiées (commit `505bcf2`) en place, en mode relecture la page n'est remplie qu'après le clic sur « Envoyer ».
  - Files: `app/Sources/Parabellum/FormRunner.swift`, `app/Sources/Parabellum/AppModel+Forms.swift`, `app/Tests/ParabellumAppTests/FormRunnerTests.swift`
  - Done test: `cd app && swift test --filter FormRunnerTests.testReviewModeFillsOnlyAfterSend 2>&1 | grep -q 'Executed 1 test, with 0 failures'` (macOS)
  - Model: sonnet
  - Security review: oui
