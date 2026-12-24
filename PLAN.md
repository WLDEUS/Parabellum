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

- [x] **T33 · Textes français restants dans l'interface anglaise**
  - Goal: Tout texte écrit dans l'app (hors messages du daemon) est traduit en anglais, y compris les mots isolés passés comme `String` que le contrôle de langue ne repère pas.
  - Files: `app/Sources/Parabellum/`, `app/Sources/ParabellumKit/`, `app/Localization/en.lproj/Localizable.strings`
  - Done test: `! grep -rnE '(\? |: |, |\(|return )"(Actif|Inactif|Actif \(automatique\)|Aucune|Jamais|Secteur|utilisateur|Alertes ouvertes|Persistance|Demandes|Abouties|Action requise|analyses|alertes|Tests de fuite|Ouvrir Freebox OS|Choisir…|Voir|Connexion…|Service injoignable|Chargement…|1 alerte ouverte|Base de menaces absente)"' app/Sources --include='*.swift' | grep -vE 'localized: |Text\("|Label\("|Button\("|ProgressView\("|navigationTitle\("|\.value\("' | grep .`
  - Model: sonnet
  - Security review: non

- [x] **T34 · Un refus du service se lit « indisponible »**
  - Goal: Quand le chargement d'une liste a échoué et que rien n'est affichable, l'écran dit que les données sont indisponibles (avec un bouton pour réessayer) au lieu d'un message rassurant de liste vide ou de compteurs à zéro.
  - Files: `app/Sources/Parabellum/AppModel+Freshness.swift`, `app/Sources/Parabellum/Views/CommonViews.swift`, `app/Sources/Parabellum/Views/DailyReportCard.swift`, `app/Sources/Parabellum/Views/QuarantineView.swift`, `app/Sources/Parabellum/Views/PersistenceView.swift`, `app/Sources/Parabellum/Views/DevicesView.swift`, `app/Sources/Parabellum/Views/ComponentsView.swift`, `app/Sources/Parabellum/Views/ScanView.swift`, `app/Sources/Parabellum/Views/GuardView.swift`, `app/Sources/Parabellum/Views/VpnView.swift`, `app/Sources/Parabellum/Views/PrivacyView.swift`, `app/Sources/Parabellum/Views/PrivacyToolsViews.swift`, `app/Sources/Parabellum/Views/PermissionsView.swift`, `app/Sources/Parabellum/Views/LanView.swift`, `app/Sources/Parabellum/Views/ReportView.swift`, `app/Localization/en.lproj/Localizable.strings`
  - Done test: `for k in daily-report daily-reports quarantine persistence devices components jobs snapshots networks privacy breaches; do grep -rqF "loadFailed(\"$k\")" app/Sources/Parabellum/Views || { echo "manque $k"; exit 1; }; done; grep -qF 'store.report == nil' app/Sources/Parabellum/Views/PermissionsView.swift && grep -q '"Données indisponibles" = ' app/Localization/en.lproj/Localizable.strings`
  - Model: sonnet
  - Security review: non

## Vie privée en ligne

- [x] **T50 · Relais DNS privé (dnscrypt-proxy, Anonymized DNSCrypt)**
  - Goal: Avec `dns.private_relay`, les requêtes DNS passent par un relais d'un autre opérateur que le résolveur ; si les relais ne répondent plus, le daemon revient seul au DNS chiffré direct (puis aux DNS d'origine), réessaie sans couper le DNS, et `DnsStatus` dit si le relais est vraiment utilisé.
  - Files: `crates/pb-core/src/config.rs`, `crates/pb-core/src/model.rs`, `crates/pb-core/examples/gen_fixtures.rs`, `crates/pb-dns/src/lib.rs`, `crates/pb-dns/src/proxy_config.rs`, `crates/pb-dns/src/manager.rs`, `crates/pb-dns/src/supervisor.rs`, `crates/pb-dns/src/system.rs`, `crates/pb-daemon/src/backends.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-cli/src/format.rs`, `app/Tests/ParabellumKitTests/Fixtures/`, `README.md`, `docs/ARCHITECTURE.md`
  - Done test: `cargo test -p pb-dns --lib supervisor::tests::relay_down_falls_back_to_direct -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T51 · Relais DNS privé dans l'app**
  - Goal: Un interrupteur active le relais DNS et l'app dit s'il est utilisé, ce qu'il cache (ton adresse IP au résolveur) et ce qu'il ne cache pas (les sites visités, à ton fournisseur d'accès).
  - Files: `app/Sources/ParabellumKit/Config.swift`, `app/Sources/ParabellumKit/Models.swift`, `app/Sources/Parabellum/Views/SettingsView.swift`, `app/Sources/Parabellum/Views/NetworkView.swift`, `app/Localization/en.lproj/Localizable.strings`, `app/Localization/fr.lproj/Localizable.strings`, `app/Tests/ParabellumKitTests/ModelDecodingTests.swift`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `grep -q 'draft.dns.privateRelay' app/Sources/Parabellum/Views/SettingsView.swift && grep -q 'relayActive' app/Sources/Parabellum/Views/NetworkView.swift && python3 scripts/ui_registry.py --check`
  - Model: sonnet
  - Security review: non

## Agent RGPD : modèle local plus sûr et plus utile

- [x] **T50 · Réponses RGPD : preuve citée et contre-vérification**
  - Goal: Le modèle local ne lit plus notre propre lettre citée dans la réponse, doit citer la phrase du message qui justifie son étiquette, et une demande n'est close (effacée, aucune donnée, refus) que si cette phrase existe dans le message et qu'une seconde question indépendante la confirme ; sinon la réponse est laissée à lire.
  - Files: `crates/pb-privacy/src/agent/text.rs` (nouveau), `crates/pb-privacy/src/agent/triage.rs` (nouveau), `crates/pb-privacy/src/agent/classify.rs`, `crates/pb-privacy/src/agent/ollama.rs`, `crates/pb-privacy/src/agent/mod.rs`, `crates/pb-privacy/src/lib.rs`, `crates/pb-privacy/src/requests.rs`, `crates/pb-privacy/src/tests.rs`, `crates/pb-daemon/src/mailagent.rs`
  - Done test: `cargo test -p pb-privacy --lib agent::triage::tests::closing_needs_a_quote_and_a_second_look -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T51 · Réponses RGPD prêtes à relire**
  - Goal: Quand un organisme demande une pièce d'identité ou des informations, ou refuse, Parabellum propose un e-mail de réponse à texte fixe, adressé à l'adresse connue de l'organisme, que l'utilisateur relit et envoie lui-même.
  - Files: `crates/pb-privacy/src/replies.rs` (nouveau), `crates/pb-privacy/src/lib.rs`, `app/Sources/ParabellumKit/ProtectionModels.swift`, `app/Sources/Parabellum/Views/PrivacyView.swift`, `app/Tests/ParabellumKitTests/ProtectionTests.swift`, `app/Localization/en.lproj/Localizable.strings`, `docs/ARCHITECTURE.md`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `cargo test -p pb-privacy --lib tests::reply_draft_is_fixed_text_to_the_known_address -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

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

## Revue de sécurité : constats moyens (docs/AUDIT-2026-12-21.md)

- [x] **T8 · Ne pas montrer les chemins sensibles à un pair IPC non fiable (IPC-8)**
  - Goal: `ListJobs`, `ListAlerts` et `ListQuarantine` appliquent à un pair non fiable la même politique que `event_is_sensitive` : chemins rédigés (ou admin exigé), comme IPC-1 / IPC-2.
  - Files: `crates/pb-core/src/ipc.rs`, `crates/pb-daemon/src/ipc.rs`, `crates/pb-daemon/src/router.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-daemon --lib router::tests::untrusted_peer_lists_without_sensitive_paths -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T9 · Garde : ne pas exempter les enfants de la CLI (GRD-1)**
  - Goal: Seuls le daemon et l'app sont exemptés de la garde d'accès aux identifiants ; un processus lancé par la CLI (`parabellum vault encrypt-folder ~/Library/Keychains`) garde `exec_indicator` et déclenche `CredentialAccess`.
  - Files: `crates/pb-daemon/src/guard/mod.rs`, `crates/pb-daemon/src/intel.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-daemon --lib guard::tests::cli_children_are_not_exempt -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T10 · Agent RGPD : rebonds et authentification des courriels (PRIV-1, PRIV-2)**
  - Goal: Un rebond non authentifié ne clôt une demande que par `MatchBy::MessageId` sur une demande existante ; seul l'`Authentication-Results` dont l'`authserv-id` est celui du fournisseur compte, son absence vaut échec, et `dmarc=pass` sans `header.from` correspondant est refusé.
  - Files: `crates/pb-privacy/src/lib.rs`, `crates/pb-privacy/src/agent/mod.rs`, `crates/pb-privacy/src/agent/parse.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-privacy --lib agent::tests::forged_bounce_and_foreign_auth_results_are_refused -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T11 · Exclusions : normaliser le chemin avant de l'exclure (AN-4)**
  - Goal: Un chemin contenant `..` (ex. `…/Parabellum/../../../private/tmp/p.json`) est résolu ou refusé avant `is_excluded`, et n'est jamais exclu de l'analyse par sa forme lexicale.
  - Files: `crates/pb-daemon/src/ctx.rs`, `crates/pb-core/src/inert.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-core --lib inert::tests::dotdot_path_is_not_excluded -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T12 · Temps réel : cache d'exécution et image exécutée disparue (AN-5, AN-7)**
  - Goal: Le cache d'exécution des scripts est indexé aussi par dev, ino et ctime (une mtime remise à l'identique ne suffit plus), et un exécutable supprimé ou remplacé juste après exec donne une alerte « image exécutée disparue ou remplacée » au lieu d'un abandon silencieux.
  - Files: `crates/pb-daemon/src/realtime.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-daemon --lib realtime::tests::exec_cache_key_includes_inode_and_ctime -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T13 · Archives et copies root (AN-6, AN-8)**
  - Goal: Un membre « bombe » ou au CRC faux est sauté sans interrompre l'analyse du reste, et une archive interrompue donne Suspicious ; les copies cédées à `nobody` sont créées en `O_EXCL|O_NOFOLLOW` dans un dossier root 0700, `fchown` sur le descripteur, puis cédées.
  - Files: `crates/pb-engine/src/containers.rs`, `crates/pb-engine/src/proc.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-engine --lib containers::tests::bad_member_does_not_hide_the_rest -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T14 · Cache persistant écrit par le worker (AN-9)**
  - Goal: Le worker ne peut écrire un verdict Clean persistant que pour un fichier d'une requête en cours, et ces entrées sont purgées après un plantage du worker.
  - Files: `crates/pb-daemon/src/scanworker/client.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-daemon --lib scanworker::client::tests::worker_cannot_persist_clean_for_foreign_key -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T15 · osquery du bundle restreint (UPD-2)**
  - Goal: Le pack osquery venu du bundle tourne en root avec `--disable_tables=curl,curl_certificate,carves` et `--disable_extensions`.
  - Files: `crates/pb-monitor/src/osquery.rs`, `crates/pb-daemon/src/scheduler.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-monitor --lib osquery::tests::bundle_pack_runs_without_network_tables -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T16 · Sauvegardes iPhone : un FIFO ne fige pas le daemon (SYS-1)**
  - Goal: `Manifest.plist` est ouvert en `O_NONBLOCK` puis vérifié par `fstat` (fichier régulier) comme `open_user_output`, et les analyses de sauvegardes sont plafonnées par un sémaphore.
  - Files: `crates/pb-daemon/src/iphone.rs`, `crates/pb-daemon/src/spyware.rs`, `docs/AUDIT-2026-12-21.md`
  - Done test: `cargo test -p pb-daemon --lib iphone::tests::fifo_manifest_does_not_block -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T17 · Validation stricte des URL, domaines et scores (fuzzing du 22/12)**
  - Goal: Les URL de formulaire et les domaines de courtier sont comparés après analyse par un parseur d'URL et mise en minuscules, y compris pour les URL déjà enregistrées, le client du worker refuse les scores non finis et les chemins de montage non normalisés, et le dépaquetage des mises à jour borne tout ce qu'il décompresse.
  - Files: `crates/pb-privacy/src/agent/classify.rs`, `crates/pb-privacy/src/lib.rs`, `crates/pb-daemon/src/scanworker/client.rs`, `crates/pb-updater/src/unpack.rs`
  - Done test: `cargo test -p pb-privacy --lib agent::classify::tests::form_url_host_is_parsed_strictly -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T18 · Attacher une image : copie privée ouverte par le daemon**
  - Goal: Le daemon ouvre lui-même l'image qu'il attache pour le worker, contrôle le fichier ouvert puis en passe à `hdiutil` un clone ou une copie bornée placée dans un dossier que le worker ne peut pas modifier, supprimée après le détachement.
  - Files: `crates/pb-daemon/src/scanworker/client.rs`
  - Done test: `cargo test -p pb-daemon --lib scanworker::client::tests::attach_uses_a_private_copy -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

## Bouton panique

Un seul geste verrouille le coffre et les dossiers chiffrés, coupe le réseau et verrouille le Mac. Rien
n'est supprimé. Un redémarrage du Mac rend toujours le réseau.

- [x] **T90 · Coupure réseau du bouton panique (service)**
  - Goal: Le service coupe tout le réseau (sauf la boucle locale) par une ancre pf à lui, la garde si le service redémarre, la retire au redémarrage du Mac, sur demande d'un administrateur ou à la désinstallation, et la commande `parabellum panic status|restore` permet de la lever sans l'app.
  - Files: `crates/pb-vpn/src/netcut.rs`, `crates/pb-vpn/src/lib.rs`, `crates/pb-core/src/ipc.rs`, `crates/pb-core/src/model.rs`, `crates/pb-daemon/src/panic.rs`, `crates/pb-daemon/src/lib.rs`, `crates/pb-daemon/src/ctx.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-daemon/src/main.rs`, `crates/pb-cli/src/panic.rs`, `crates/pb-cli/src/lib.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/commands.rs`, `crates/pb-cli/src/protect.rs`, `scripts/uninstall.sh`
  - Done test: `cargo test -p pb-vpn --lib netcut::tests::kept_after_a_crash_removed_after_a_reboot -- --exact 2>&1 | grep -q 'test result: ok. 1 passed' && cargo test -p pb-core --lib ipc::tests::panic_requests -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T91 · Verrouiller tous les dossiers chiffrés ouverts (CLI)**
  - Goal: `parabellum vault lock-all --force` verrouille le coffre et chaque paquet `.coffre` ouvert, sans toucher aux autres images disque, et dit lesquels ont résisté.
  - Files: `crates/pb-cli/src/vault/mod.rs`, `crates/pb-cli/src/vault/command.rs`, `crates/pb-cli/src/vault/tests.rs`
  - Done test: `cargo test -p pb-cli --lib vault::tests::lock_all_locks_only_our_images -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T92 · Bouton panique dans l'app**
  - Goal: Tenir ⌃⌥⌘P une seconde, ou le bouton du panneau de menus, lance en parallèle les trois verrouillages ; au retour l'app dit ce qui a réussi et propose de rétablir le réseau.
  - Files: `app/Sources/ParabellumKit/Panic.swift`, `app/Sources/ParabellumKit/Request.swift`, `app/Sources/ParabellumKit/Vault.swift`, `app/Sources/Parabellum/AdminAuthorizer.swift`, `app/Sources/Parabellum/AppDelegate.swift`, `app/Sources/Parabellum/AppModel.swift`, `app/Sources/Parabellum/GlobalHotKey.swift`, `app/Sources/Parabellum/ScreenLock.swift`, `app/Sources/Parabellum/Stores/PanicStore.swift`, `app/Sources/Parabellum/Views/PanicViews.swift`, `app/Sources/Parabellum/Views/MenuBarContentView.swift`, `app/Sources/Parabellum/Views/SettingsView.swift`, `app/Localization/en.lproj/Localizable.strings`, `app/Tests/ParabellumKitTests/PanicTests.swift`, `app/Tests/ParabellumKitTests/Fixtures/requests.jsonl`, `app/Tests/ParabellumKitTests/Fixtures/requires_admin.jsonl`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `cd app && swift test --filter PanicTests` (macOS, en CI)

## Transfert de fichiers chiffré par lien

Transfert de pair à pair : l'expéditeur sert le fichier chiffré depuis un service onion Tor éphémère, le lien
porte l'adresse et la clé. Second mode : un fichier chiffré que l'on dépose soi-même (release GitHub, clé USB…),
avec un lien qui porte son adresse HTTPS et la clé. Conception : `docs/TRANSFER.md`.

- [x] **T80 · Format chiffré et lien (`pb-transfer`)**
  - Goal: Des fichiers et dossiers sont regroupés sans métadonnées du Mac, chiffrés au format age (clé post-quantique unique, mot de passe facultatif) puis rouverts sans jamais écrire hors du dossier de réception ; le lien se lit et s'écrit strictement.
  - Files: `Cargo.toml`, `Cargo.lock`, `crates/pb-transfer/Cargo.toml`, `crates/pb-transfer/src/lib.rs`, `crates/pb-transfer/src/link.rs`, `crates/pb-transfer/src/seal.rs`, `crates/pb-transfer/src/archive.rs`
  - Done test: `cargo test -p pb-transfer --lib archive::tests::hostile_archive_never_escapes -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T81 · Transport Tor (`pb-transfer`)**
  - Goal: L'expéditeur sert un fichier chiffré par un service onion éphémère qui s'arrête après une livraison confirmée, et le destinataire le télécharge (service onion, ou adresse HTTPS par Tor) avec reprise et taille bornée.
  - Files: `Cargo.lock`, `crates/pb-transfer/Cargo.toml`, `crates/pb-transfer/src/lib.rs`, `crates/pb-transfer/src/http.rs`, `crates/pb-transfer/src/serve.rs`, `crates/pb-transfer/src/fetch.rs`, `crates/pb-transfer/src/tor.rs`, `crates/pb-transfer/tests/private_tor.rs`, `scripts/test-transfer-tor.sh`
  - Done test: `scripts/test-transfer-tor.sh 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T82 · Commande `parabellum transfer`**
  - Goal: `transfer send`, `transfer pack`, `transfer link` et `transfer receive` fonctionnent sans root ni daemon, lisent les secrets sur l'entrée standard et rendent compte en JSON ligne par ligne.
  - Files: `Cargo.lock`, `crates/pb-cli/Cargo.toml`, `crates/pb-cli/src/lib.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/commands.rs`, `crates/pb-cli/src/transfer.rs`
  - Done test: `cargo test -p pb-cli --lib transfer::tests::pack_then_receive_round_trip -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T83 · Écran « Transfert »**
  - Goal: L'app envoie et reçoit des fichiers depuis une entrée « Transfert » de la barre latérale, et un lien `parabellum://receive` ouvre la réception sans rien télécharger avant l'accord de l'utilisateur.
  - Files: `app/Sources/ParabellumKit/Transfer.swift`, `app/Sources/ParabellumKit/ParabellumURL.swift`, `app/Sources/Parabellum/Stores/TransferStore.swift`, `app/Sources/Parabellum/Views/TransferView.swift`, `app/Sources/Parabellum/Views/MainWindowView.swift`, `app/Sources/Parabellum/Presentation.swift`, `app/Sources/Parabellum/AppModel.swift`, `app/Sources/Parabellum/URLActions.swift`, `app/Localization/en.lproj/Localizable.strings`, `app/Tests/ParabellumKitTests/TransferTests.swift`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `python3 -I scripts/ui_registry.py --check && grep -q TransferView docs/ui-registry.json` puis `swift test --filter TransferTests` (CI macOS)
  - Model: opus
  - Security review: oui

## Clé VPN (docs/VPN-KEY.md)

- [x] **T70 · Clé VPN : magasin, contenu de la clé USB, écoute sur le Mac**
  - Goal: Parabellum crée, liste, révoque et fait expirer des clés VPN, produit les fichiers à copier sur la clé USB et tient un `sshd` dédié, sans privilèges, qui n'accepte que ces clés et rien d'autre qu'un mandataire SOCKS local.
  - Files: `crates/pb-vpn/src/vpnkey/`, `crates/pb-vpn/src/lib.rs`, `crates/pb-vpn/src/sys.rs`, `crates/pb-vpn/src/testutil.rs`, `crates/pb-vpn/tests/vpn_key.rs`, `crates/pb-core/src/model.rs`, `crates/pb-core/src/paths.rs`
  - Done test: `PB_REQUIRE_SSHD=1 cargo test -p pb-vpn --test vpn_key 2>&1 | grep -qE 'test result: ok. [1-9][0-9]* passed'`
  - Model: opus
  - Security review: oui

- [x] **T71 · Clé VPN : tunnel et coupe-circuit à travers la clé**
  - Goal: Quand une clé est choisie comme sortie, le VPN sing-box passe par son mandataire local, exclut l'adresse de l'ordinateur distant, attend la clé sans couper Internet et s'arrête quand elle part.
  - Files: `crates/pb-vpn/src/service.rs`, `crates/pb-vpn/src/service/tests.rs`, `crates/pb-vpn/src/singbox.rs`, `crates/pb-vpn/src/killswitch.rs`, `crates/pb-vpn/src/profile.rs`, `crates/pb-vpn/src/lib.rs`
  - Done test: `cargo test -p pb-vpn --lib service::tests::vpn_key_is_used_as_exit -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T72 · Clé VPN : commandes du daemon et de la CLI**
  - Goal: `parabellum vpn key` liste, crée (fichiers écrits sur le support choisi), choisit et révoque une clé, avec approbation administrateur côté daemon.
  - Files: `crates/pb-core/src/ipc.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/protect.rs`
  - Done test: `cargo test -p pb-cli --lib protect::tests::vpn_key_files_are_written -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T73 · Clé VPN : écran de l'app**
  - Goal: L'écran VPN permet de créer une clé sur un support choisi, d'afficher son code une seule fois, de voir si elle est branchée, de l'utiliser comme sortie et de la révoquer.
  - Files: `app/Sources/ParabellumKit/VpnKeyModels.swift`, `app/Sources/ParabellumKit/Request.swift`, `app/Sources/Parabellum/Views/VpnKeyView.swift`, `app/Sources/Parabellum/Views/VpnView.swift`, `app/Tests/ParabellumKitTests/VpnKeyTests.swift`, `app/Localization/en.lproj/Localizable.strings`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `python3 -I scripts/ui_registry.py --check && grep -q VpnKeySection app/Sources/Parabellum/Views/VpnView.swift`
  - Model: sonnet
  - Security review: non

- [x] **T74 · Clés VPN à usage unique**
  - Goal: Une clé VPN peut être à usage unique : la première connexion réussie la consomme, y compris après un plantage du daemon, sans couper la session en cours ni les autres.
  - Files: `crates/pb-vpn/src/vpnkey/`, `crates/pb-core/src/model.rs`, `crates/pb-vpn/src/testutil.rs`, `crates/pb-vpn/tests/vpn_key.rs`
  - Done test: `PB_REQUIRE_SSHD=1 cargo test -p pb-vpn --test vpn_key one_time_key_works_once -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T75 · Clé VPN invité : naviguer à travers le Mac**
  - Goal: L'ordinateur où l'on branche une clé invité, toujours à usage unique, navigue dans une fenêtre séparée à travers le Mac et son VPN, sans pouvoir joindre le Mac ni son réseau local.
  - Files: `crates/pb-vpn/src/vpnkey/`, `crates/pb-vpn/src/singbox.rs`, `crates/pb-vpn/src/killswitch.rs`, `crates/pb-vpn/src/service.rs`, `crates/pb-vpn/src/sys.rs`, `crates/pb-vpn/src/testutil.rs`, `crates/pb-vpn/tests/vpn_key.rs`, `docs/VPN-KEY.md`
  - Done test: `PB_REQUIRE_SSHD=1 cargo test -p pb-vpn --test vpn_key guest_key_reaches_only_the_filtered_proxy -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T76 · Clés à usage unique et invité : daemon et CLI**
  - Goal: `parabellum vpn key create` accepte `--guest` et `--once`, la liste montre la sorte et l'état « utilisée », et une clé invité ne peut pas être choisie comme sortie.
  - Files: `crates/pb-core/src/ipc.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/protect.rs`, `docs/VPN-KEY.md`
  - Done test: `cargo test -p pb-cli --lib protect::tests::guest_key_is_created_and_listed -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T77 · Clés à usage unique et invité : écran de l'app**
  - Goal: L'écran VPN propose les deux sortes de clés et l'usage unique à la création, et montre si une clé est en attente, connectée ou utilisée.
  - Files: `app/Sources/ParabellumKit/VpnKeyModels.swift`, `app/Sources/ParabellumKit/Request.swift`, `app/Sources/Parabellum/Views/VpnKeyView.swift`, `app/Tests/ParabellumKitTests/VpnKeyTests.swift`, `app/Localization/en.lproj/Localizable.strings`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `python3 -I scripts/ui_registry.py --check && grep -q usedAt app/Sources/Parabellum/Views/VpnKeyView.swift`
  - Model: sonnet
  - Security review: non

## Mode Tor par application (docs/TOR-MODE.md)

- [x] **T100 · Client Tor local (`parabellum tor-proxy`)**
  - Goal: Un processus sans privilèges reçoit une socket d'écoute sur son entrée standard, y sert un SOCKS5 qui ne sort que par Tor avec des circuits séparés par nom d'utilisateur, et publie son état dans un fichier.
  - Files: `crates/pb-transfer/src/proxy.rs`, `crates/pb-transfer/src/tor.rs`, `crates/pb-transfer/src/lib.rs`, `crates/pb-transfer/tests/private_tor.rs`, `crates/pb-cli/src/commands.rs`, `crates/pb-cli/src/tor_proxy.rs`, `crates/pb-cli/src/lib.rs`, `crates/pb-cli/src/cli.rs`, `scripts/test-transfer-tor.sh`
  - Done test: `cargo test -p pb-transfer --lib proxy::tests::socks_needs_a_user_and_never_connects_directly -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'` et `scripts/test-transfer-tor.sh`
  - Model: opus
  - Security review: oui

- [x] **T101 · Tri par app et coupe-circuit (`pb-vpn`)**
  - Goal: Un service pose les règles pf, lance le client Tor et sing-box, envoie les apps choisies dans Tor sans aucun repli direct, reste fermé en cas de panne et signale les programmes enfants non couverts.
  - Files: `crates/pb-core/src/config.rs`, `crates/pb-core/src/model.rs`, `crates/pb-core/src/paths.rs`, `crates/pb-vpn/src/lib.rs`, `crates/pb-vpn/src/sys.rs`, `crates/pb-vpn/src/testutil.rs`, `crates/pb-vpn/src/killswitch.rs`, `crates/pb-vpn/src/runner.rs`, `crates/pb-vpn/src/vpnkey/create.rs`, `crates/pb-vpn/src/torapps/`, `crates/pb-vpn/Cargo.toml`, `Cargo.lock`
  - Done test: `cargo test -p pb-vpn --lib torapps::tests::stays_closed_when_the_engine_dies -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T102 · Noms de sites pendant le mode Tor (`pb-dns`)**
  - Goal: Pendant le mode Tor, dnscrypt-proxy garde les listes de blocage, renvoie tout à sing-box, ne contacte aucun résolveur et n'écrit aucun nom.
  - Files: `crates/pb-dns/src/lib.rs`, `crates/pb-dns/src/proxy_config.rs`, `crates/pb-dns/src/manager.rs`, `crates/pb-dns/src/supervisor.rs`
  - Done test: `cargo test -p pb-dns --lib proxy_config::tests::tor_mode_contacts_no_resolver -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T103 · Mode Tor : daemon, CLI, désinstallation**
  - Goal: `parabellum tor status|on|off|add|remove` pilote le service avec approbation administrateur pour ce qui affaiblit la protection, le VPN et le mode Voyage ne le contredisent pas, le mode sans échec reste fermé et la désinstallation rend le réseau.
  - Files: `crates/pb-core/src/ipc.rs`, `crates/pb-daemon/src/tor.rs`, `crates/pb-daemon/src/lib.rs`, `crates/pb-daemon/src/main.rs`, `crates/pb-daemon/src/daemon.rs`, `crates/pb-daemon/src/ctx.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-daemon/src/travel.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/lib.rs`, `crates/pb-cli/src/commands.rs`, `crates/pb-cli/src/tor.rs`, `crates/pb-cli/src/tor/offline.rs`, `crates/pb-cli/src/protect.rs`, `crates/pb-cli/src/format.rs`, `crates/pb-daemon/src/vpn.rs`, `crates/pb-daemon/src/ipc.rs`, `crates/pb-vpn/src/torapps/`, `scripts/uninstall.sh`, `docs/TOR-MODE.md`
  - Done test: `cargo test -p pb-daemon --lib tor::tests::vpn_and_tor_exclude_each_other -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T104 · Mode Tor : vrai macOS en CI**
  - Goal: Sur un runner macOS, avec les vraies règles pf, le vrai sing-box et un faux Tor local, une app choisie ne sort que par le SOCKS, une autre sort en direct, et rien ne sort quand le SOCKS ou sing-box s'arrête.
  - Files: `crates/pb-vpn/tests/tor_apps.rs`, `crates/pb-vpn/Cargo.toml`, `crates/pb-cli/src/tor_proxy.rs`, `.github/workflows/ci.yml`
  - Done test: étape CI macOS « Tor mode for apps (real pf and sing-box) » verte
  - Model: opus
  - Security review: oui

- [x] **T105 · Écran « Mode Tor »**
  - Goal: L'app choisit les apps, active et désactive le mode, montre en clair si elles sont protégées, bloquées ou non couvertes, et dit ce que le mode ne cache pas.
  - Files: `app/Sources/ParabellumKit/TorModels.swift`, `app/Sources/ParabellumKit/Request.swift`, `app/Sources/ParabellumKit/Config.swift`, `app/Sources/ParabellumKit/ServerMessage.swift`, `app/Sources/Parabellum/Stores/TorStore.swift`, `app/Sources/Parabellum/Views/TorView.swift`, `app/Sources/Parabellum/Views/MainWindowView.swift`, `app/Sources/Parabellum/Presentation.swift`, `app/Sources/Parabellum/AppModel.swift`, `app/Sources/Parabellum/AppModel+Freshness.swift`, `app/Sources/Parabellum/AdminAuthorizer.swift`, `app/Localization/en.lproj/Localizable.strings`, `app/Tests/ParabellumKitTests/TorTests.swift`, `app/Tests/ParabellumKitTests/Fixtures/`, `crates/pb-core/examples/gen_fixtures.rs`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `python3 -I scripts/ui_registry.py --check && grep -q TorView docs/ui-registry.json` puis `swift test --filter TorTests` (CI macOS)
  - Model: opus
  - Security review: non

## Traces qui identifient le Mac (docs/IDENTITY.md)

- [x] **T60 · Traces du Mac : noms neutres, Bonjour, état des adresses**
  - Goal: Le daemon et la CLI (`parabellum identity`) remplacent les noms du Mac par « Mac », coupent en option les annonces Bonjour, rétablissent les valeurs d'avant et disent si l'adresse Wi-Fi utilisée est privée, selon docs/IDENTITY.md.
  - Files: `crates/pb-core/src/model.rs`, `crates/pb-core/src/ipc.rs`, `crates/pb-core/examples/gen_fixtures.rs`, `crates/pb-daemon/src/identity.rs`, `crates/pb-daemon/src/lib.rs`, `crates/pb-daemon/src/ctx.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-cli/src/identity.rs`, `crates/pb-cli/src/lib.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/commands.rs`, `crates/pb-cli/src/protect.rs`, `app/Tests/ParabellumKitTests/Fixtures/`, `scripts/uninstall.sh`, `.github/workflows/ci.yml`
  - Done test: `cargo test -p pb-daemon --lib identity::tests::mask_then_restore_puts_names_back -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T61 · Traces du Mac : écran de l'app**
  - Goal: Une section « Traces du Mac » montre par observateur ce qui est visible, propose de masquer ou de rétablir, et dit clairement ce qui ne peut pas être masqué.
  - Files: `app/Sources/ParabellumKit/IdentityModels.swift`, `app/Sources/ParabellumKit/Request.swift`, `app/Sources/Parabellum/AppModel.swift`, `app/Sources/Parabellum/AppModel+Freshness.swift`, `app/Sources/Parabellum/AdminAuthorizer.swift`, `app/Sources/Parabellum/Stores/IdentityStore.swift`, `app/Sources/Parabellum/Views/IdentityView.swift`, `app/Sources/Parabellum/Views/MainWindowView.swift`, `app/Tests/ParabellumKitTests/IdentityTests.swift`, `app/Tests/ParabellumKitTests/ProtocolTests.swift`, `app/Localization/en.lproj/Localizable.strings`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `cd app && swift test --filter IdentityTests` (macOS, CI)
  - Model: opus
  - Security review: non

- [x] **T19 · Programmes auxiliaires : un seul utilitaire pour changer d'identité**
  - Goal: Tous les programmes que le service lance sous un autre compte passent par un même utilitaire (crate `pb-identity`) qui fixe la liste des groupes au seul groupe du compte, change de groupe puis de compte et vérifie le résultat avant de lancer le programme.
  - Files: `Cargo.toml`, `Cargo.lock`, `crates/pb-identity/Cargo.toml`, `crates/pb-identity/src/lib.rs`, `crates/pb-engine/Cargo.toml`, `crates/pb-daemon/Cargo.toml`, `crates/pb-updater/Cargo.toml`, `crates/pb-engine/src/proc.rs`, `crates/pb-engine/src/clamav.rs`, `crates/pb-engine/src/quarantine.rs`, `crates/pb-updater/src/process.rs`, `crates/pb-updater/src/adblock.rs`, `crates/pb-daemon/src/clamd.rs`, `crates/pb-daemon/src/mailagent.rs`, `crates/pb-daemon/src/permissions/mod.rs`, `crates/pb-daemon/src/guard/mod.rs`, `crates/pb-daemon/src/guard/snapshots.rs`, `crates/pb-daemon/src/iphone.rs`, `crates/pb-daemon/src/spyware.rs`, `crates/pb-daemon/src/system.rs`, `crates/pb-monitor/src/user.rs`, `crates/pb-cli/src/protect.rs`, `crates/pb-vpn/Cargo.toml`, `crates/pb-vpn/src/sys.rs`, `fuzz/Cargo.lock`
  - Done test: `cargo test -p pb-identity --lib tests::child_gets_only_its_own_group -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

## Ouverture sûre de documents (docs/SAFE-DOCUMENTS.md)

- [x] **T62 · Convertir un PDF suspect en images dans un processus isolé**
  - Goal: `parabellum document convert <fichier.pdf>` écrit à côté de l'original un nouveau PDF fait seulement d'images, le document hostile n'étant lu que par un processus sans privilèges, sans réseau et borné en temps, mémoire et sortie, jamais par le daemon.
  - Files: `crates/pb-core/src/seatbelt.rs`, `crates/pb-core/src/lib.rs`, `crates/pb-core/Cargo.toml`, `crates/pb-daemon/src/scanworker/sandbox.rs`, `crates/pb-cli/src/document/`, `crates/pb-cli/src/lib.rs`, `crates/pb-cli/src/main.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/commands.rs`, `crates/pb-cli/Cargo.toml`, `Cargo.lock`, `crates/pb-cli/tests/document_sandbox.rs`, `.github/workflows/ci.yml`, `docs/SAFE-DOCUMENTS.md`
  - Done test: `cargo test -p pb-cli --lib document::supervisor::tests::hostile_worker_leaves_no_output -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'` (puis, sur macOS : `cargo test -p pb-cli --test document_sandbox`)
  - Model: opus
  - Security review: oui

- [x] **T63 · Écran « Ouvrir un document suspect »**
  - Goal: L'écran Analyse et le menu Parabellum du Finder proposent de convertir un PDF suspect puis d'ouvrir la copie en images, en disant que le risque baisse sans disparaître et ce que la copie perd.
  - Files: `app/Sources/Parabellum/Views/SafeDocumentViews.swift`, `app/Sources/Parabellum/Views/ScanView.swift`, `app/Sources/Parabellum/FinderActions.swift`, `app/Sources/Parabellum/URLActions.swift`, `app/Sources/ParabellumKit/SafeDocument.swift`, `app/Sources/ParabellumKit/ParabellumURL.swift`, `app/FinderExtension/ParabellumFinderSync.swift`, `app/Tests/ParabellumKitTests/SafeDocumentTests.swift`, `app/Localization/en.lproj/Localizable.strings`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`, `README.md`
  - Done test: `python3 -I scripts/ui_registry.py --check && grep -q SafeDocumentRow app/Sources/Parabellum/Views/ScanView.swift` (puis, sur macOS : `cd app && swift test --filter SafeDocumentTests`)
  - Model: sonnet
  - Security review: oui

## Score de visibilité en ligne (docs/VISIBILITY.md)

- [x] **T110 · Score de visibilité : calcul et commandes du daemon**
  - Goal: Le daemon calcule, sans aucune requête réseau, le rapport de visibilité (fourchette, domaines, choses à faire) selon docs/VISIBILITY.md, et enregistre qu'une fuite est traitée.
  - Files: `crates/pb-core/src/model.rs`, `crates/pb-core/src/ipc.rs`, `crates/pb-core/examples/gen_fixtures.rs`, `crates/pb-privacy/src/visibility.rs`, `crates/pb-privacy/src/breach.rs`, `crates/pb-privacy/src/lib.rs`, `crates/pb-privacy/src/tests.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-daemon/src/ipc.rs`, `crates/pb-daemon/src/report.rs`, `app/Tests/ParabellumKitTests/Fixtures/`
  - Done test: `cargo test -p pb-privacy --lib visibility::tests::unknown_never_lowers_the_score -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T111 · Score de visibilité : CLI**
  - Goal: `parabellum privacy visibility` affiche les choses à faire puis la fourchette, et `privacy breaches --done / --undo <fuite> --email <adresse>` marque une fuite traitée ou non.
  - Files: `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/protect.rs`, `README.md`
  - Done test: `cargo test -p pb-cli --lib protect::tests::visibility_says_unknown_and_never_anonymous -- --exact 2>&1 | grep -q 'test result: ok. 1 passed'`
  - Model: sonnet
  - Security review: oui

- [x] **T112 · Score de visibilité : écran de l'app**
  - Goal: Vie privée s'ouvre sur un onglet « Visibilité » qui liste quoi régler en premier, puis la fourchette et l'état de chaque domaine, et l'onglet Fuites permet de marquer une fuite réglée.
  - Files: `app/Sources/ParabellumKit/VisibilityModels.swift`, `app/Sources/ParabellumKit/ProtectionModels.swift`, `app/Sources/ParabellumKit/Request.swift`, `app/Sources/Parabellum/AppModel.swift`, `app/Sources/Parabellum/AppModel+Protection.swift`, `app/Sources/Parabellum/AppModel+Freshness.swift`, `app/Sources/Parabellum/Views/VisibilityView.swift`, `app/Sources/Parabellum/Views/PrivacyView.swift`, `app/Sources/Parabellum/Views/PrivacyToolsViews.swift`, `app/Tests/ParabellumKitTests/VisibilityTests.swift`, `app/Tests/ParabellumKitTests/ProtocolTests.swift`, `app/Localization/en.lproj/Localizable.strings`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `python3 -I scripts/ui_registry.py --check && grep -q VisibilityTab app/Sources/Parabellum/Views/PrivacyView.swift` (puis, sur macOS : `cd app && swift test --filter VisibilityTests`)
  - Model: opus
  - Security review: non

## Mode haut risque (docs/HIGH-RISK.md)

Un niveau du mode Voyage, plus strict, pour les personnes visées personnellement (journalistes, militants, élus).
Même instantané, même retour arrière. Une app ne peut pas activer le mode Isolement d'Apple : elle y guide.

- [x] **T120 · Mode haut risque : service et CLI**
  - Goal: Le mode haut risque ajoute au mode Voyage le blocage de toutes les connexions entrantes et les protections USB strictes, sait passer de « voyage » à « haut risque » sans perdre les réglages d'origine, et `parabellum high-risk` l'active, l'affiche et le désactive.
  - Files: `crates/pb-core/src/config.rs`, `crates/pb-core/src/ipc.rs`, `crates/pb-core/src/model.rs`, `crates/pb-core/examples/gen_fixtures.rs`, `crates/pb-daemon/src/travel.rs`, `crates/pb-daemon/src/devices.rs`, `crates/pb-daemon/src/router.rs`, `crates/pb-cli/src/cli.rs`, `crates/pb-cli/src/commands.rs`, `crates/pb-cli/src/protect.rs`, `crates/pb-cli/src/travel.rs`, `app/Tests/ParabellumKitTests/Fixtures/`, `docs/HIGH-RISK.md`, `README.md`
  - Done test: `cargo test -p pb-daemon --lib travel::tests::high_risk_upgrade_keeps_the_original_settings -- --exact | grep -q '1 passed' && cargo test -p pb-daemon --lib travel::tests::snapshot_without_usb_fields_still_loads -- --exact | grep -q '1 passed' && cargo test -p pb-cli --lib travel::tests::high_risk_command -- --exact | grep -q '1 passed'`
  - Model: opus
  - Security review: oui

- [x] **T121 · Mode haut risque dans l'app**
  - Goal: L'écran VPN active le mode haut risque, montre ce qui est appliqué et ce qui reste à faire à la main (mode Isolement d'Apple, accessoires, partages encore ouverts, FileVault), sans jamais présenter une vérification impossible comme une protection active.
  - Files: `app/Sources/ParabellumKit/Travel.swift`, `app/Sources/ParabellumKit/Config.swift`, `app/Sources/ParabellumKit/Request.swift`, `app/Sources/Parabellum/Stores/TravelStore.swift`, `app/Sources/Parabellum/Views/TravelViews.swift`, `app/Sources/Parabellum/Views/VpnView.swift`, `app/Sources/Parabellum/Views/SettingsView.swift`, `app/Tests/ParabellumKitTests/TravelShortcutsTests.swift`, `app/Tests/ParabellumKitTests/ProtocolTests.swift`, `app/Localization/en.lproj/Localizable.strings`, `docs/ui-registry.json`, `docs/UI-REGISTRY.md`
  - Done test: `python3 scripts/check_localization.py && python3 scripts/ui_registry.py --check && grep -q 'HighRiskCard(store' app/Sources/Parabellum/Views/VpnView.swift && grep -q 'func testHighRisk' app/Tests/ParabellumKitTests/TravelShortcutsTests.swift`
  - Model: sonnet
  - Security review: oui
