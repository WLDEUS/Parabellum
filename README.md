# Parabellum

Antivirus personnel et open source pour **macOS 14+ sur Apple Silicon**. Un seul Mac, usage perso, aucune distribution.

> On n'écrit pas de moteur de détection : on orchestre des briques open source éprouvées (ClamAV, YARA-X, osquery,
> `eslogger` d'Apple, outils Objective-See, dnscrypt-proxy, uBlock Origin Lite) et on code seulement la colle,
> l'interface et le pipeline de mise à jour de la base.

## Fonctionnalités

| Domaine | Ce que fait Parabellum | Briques |
|---|---|---|
| Analyse à la demande | Fichiers, dossiers, DMG (montés en lecture seule), PKG (dépaquetés), ZIP — ouverts par un processus non privilégié dans un bac à sable Seatbelt, jamais par le daemon root | Base de hash, YARA-X, ClamAV (`clamd` chargé à la demande, `clamscan` de secours) |
| Documents suspects | Un PDF est converti en une copie composée seulement d'images, dans un processus isolé sans réseau ni accès au dossier personnel : écran Analyse, menu du Finder ou `parabellum document convert`. Le risque baisse sans disparaître ([détails](docs/SAFE-DOCUMENTS.md)) | CoreGraphics, Seatbelt |
| Rapport des alertes | Export complet (résumé par gravité / statut / type, puis chaque alerte avec chemin, SHA-256, processus) en PDF, HTML, CSV, JSON ou Markdown, filtrable par période et gravité : Alertes › Exporter, ou `parabellum export-alerts` | Rendu par le daemon (`export_alerts`) |
| Clic droit dans le Finder | Sous-menu « Parabellum » (extension Finder) et Actions rapides : analyser, supprimer les métadonnées (copie nettoyée), chiffrer un dossier, supprimer définitivement ; dans le sous-menu seulement, ouvrir un PDF en version sûre | Extension FinderSync + `NSServices` |
| Dossiers chiffrés | Un dossier devient `<nom>.coffre` : image disque APFS AES-256, copie vérifiée (SHA-256) avant suppression définitive de l'original ; ouverture par double-clic avec Touch ID (clé de la Secure Enclave), fichier clé ou mot de passe (secours, même sans Parabellum) | `hdiutil`, CryptoKit |
| Suppression définitive | Réécriture aléatoire, renommage, suppression, puis suppression des instantanés Time Machine locaux pris depuis la création des fichiers (option, admin). Limites du SSD expliquées dans l'app ; FileVault reste la vraie garantie | `tmutil` |
| Analyse complète | Tout le disque de démarrage (sauf le volume système scellé d'Apple), à la demande (`parabellum full-scan`) et automatiquement (par défaut chaque semaine, Mac inactif et sur secteur) ; fichiers iCloud non téléchargés ignorés ; volumes externes en option | Moteur Parabellum + ClamAV (clamd) |
| Temps réel | Téléchargements, Bureau, Documents, Applications, programmes lancés : analyse puis quarantaine juste après | FSEvents, `eslogger` (observation seule) |
| Persistance | Nouveaux LaunchAgents/Daemons et éléments de connexion, chasse quotidienne | Moniteur maison, osquery, BlockBlock (option) |
| Périphériques | Scan auto des volumes externes, alerte nouveau clavier (BadUSB), Bluetooth, Thunderbolt, interfaces réseau, nouveaux Wi-Fi | IOKit, `system_profiler` |
| Quarantaine | Fichier neutralisé + métadonnées, restauration exacte, jamais de suppression silencieuse | Rust |
| Base de menaces | Reconstruite chaque nuit en CI, signée minisign, bascule atomique + rollback ; signatures ClamAV via `freshclam` | GitHub Actions, abuse.ch, règles YARA |
| ML | Classifieur Mach-O : peut rendre un fichier « suspect », jamais « malveillant », ne met rien en quarantaine | LightGBM (entraîné en CI) |
| Pubs et trackers | DNS global (malware, pubs, trackers), fail-open ; uBlock Origin Lite dans Chrome et Safari (état vérifié) | dnscrypt-proxy, listes Hagezi/OISD, uBO Lite |
| Relais DNS privé (option) | Les requêtes DNS chiffrées passent par un relais d'un autre opérateur : le résolveur ne voit plus ton adresse IP, le relais ne voit pas les noms demandés. Ce n'est pas un VPN : ton fournisseur d'accès voit toujours les sites auxquels tu te connectes. Si les relais ne répondent pas, retour automatique au DNS chiffré direct (indiqué dans l'état) | dnscrypt-proxy (Anonymized DNSCrypt) |
| VPN | sing-box géré par le daemon (liens ss/vless/vmess/trojan/hysteria2/tuic/wireguard, abonnements, `.conf` WireGuard : les nœuds Shadowrocket s'importent tels quels) ou VPN déjà configuré dans macOS ; connexion auto sur les réseaux non fiables ; kill switch pf ; tests de fuite IPv4/IPv6/DNS | sing-box (épinglé, provenance vérifiée), `pfctl`, `scutil` |
| Réseau local | Usurpation de la box (ARP spoofing), MAC de la box sur une autre IP, Wi-Fi connu devenu ouvert (faux point d'accès) | Table ARP, routage |
| Vols de données | Lecture des cookies / mots de passe des navigateurs, du Trousseau ou de portefeuilles crypto par un programme non approuvé, fausse fenêtre de mot de passe, exfiltration : arrêt + alerte | `eslogger`, allowlist Team ID |
| Rançongiciels | Fichiers leurres, rafales de chiffrement/renommage : programme suspendu jusqu'à décision ; instantanés APFS horaires et restauration de fichiers | `eslogger`, `tmutil` |
| Vie privée | Demandes d'effacement RGPD (art. 17) aux courtiers en données, délai d'un mois, relances, plainte CNIL ; fuites de données de tes adresses ; Pwned Passwords ; alias e-mail ; nettoyage des métadonnées | Listes Datenanfragen + Eraser, XposedOrNot / HIBP, addy.io / SimpleLogin |
| Suivi | App de barre de menus, notifications, rapport hebdomadaire, CLI `parabellum` | SwiftUI, Rust |
| Mode Voyage | Un clic pour les Wi-Fi publics : VPN permanent + kill switch, DNS bloquant, coupe-feu activé et furtif (option : tout entrant bloqué), AirDrop coupé (option : Bluetooth) ; un clic rétablit exactement l'état d'avant (les réglages changés entre-temps sont gardés). Proposé, ou activé automatiquement, sur un réseau non approuvé | `socketfilterfw`, pb-vpn, pb-dns |
| Transfert de fichiers | Envoi chiffré par un simple lien, de Mac à Mac à travers Tor, sans compte ni serveur ; ou fichier chiffré à déposer où l'on veut (GitHub, clé USB). Voir [docs/TRANSFER.md](docs/TRANSFER.md) | age (hybride post-quantique), Arti |
| Mode Tor par application | Les apps choisies passent par Tor et n'ont plus Internet si Tor tombe ; le reste du Mac garde sa connexion. Cache l'adresse IP, pas l'identité : un navigateur ordinaire reste reconnaissable, une personne réellement en danger doit utiliser Tor Browser. Voir [docs/TOR-MODE.md](docs/TOR-MODE.md) | sing-box, Arti, `pfctl` |
| Bouton panique | Tenir ⌃⌥⌘P une seconde (ou le bouton du panneau de menus) : le coffre et tous les dossiers chiffrés ouverts se verrouillent, tout le réseau est coupé et l'écran se verrouille, en même temps et sans question. Rien n'est supprimé, mais les modifications non enregistrées dans ces dossiers sont perdues. Le réseau revient avec Touch ID ou le mot de passe, ou au redémarrage du Mac | `pfctl`, `hdiutil` |
| Raccourcis | Liens `parabellum://` (app Raccourcis « Ouvrir l'URL », Raycast, scripts) et CLI ; trois widgets de bureau (protection et alertes, analyses et mises à jour, actions rapides) | URL scheme, WidgetKit |
| Maintenance | Composants tiers installés depuis leurs releases officielles, signature vérifiée, mis à jour automatiquement | `pb-updater` |

## Architecture

```
Parabellum.app (SwiftUI, LaunchAgent)  ── JSON lignes sur /var/run/parabellum.sock ──┐
parabellum (CLI)                       ─────────────────────────────────────────────┤
                                                                                     ▼
parabellumd (Rust, LaunchDaemon root) : pb-monitor (FSEvents, eslogger, persistance, périphériques)
                                        pb-engine (hash, YARA-X, ClamAV, DMG/PKG, quarantaine)
                                        pb-ml, pb-updater (base signée, composants), pb-dns, SQLite
                                        pb-vpn (sing-box, kill switch pf, réseaux), pb-privacy (RGPD, fuites, alias)
GitHub Actions : base nocturne signée (release db-latest), modèle ML hebdo, .pkg de l'app
```

Détails, choix et contrats : [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Build et installation : [docs/INSTALL.md](docs/INSTALL.md).

## Démarrage rapide

1. Vérifier le Mac de dev : `make dev-check` (macOS 14+, arm64, outils Xcode, Rust, Swift).
2. `make protect-repo`, puis créer les clés de signature : `make keys` (base) et `scripts/setup-release-key.sh` (paquets). Clés publiques dans `keys/` ; les clés secrètes, protégées par mot de passe, vont dans les environnements GitHub `db-signing` et `release` ([SECURITY-SUPPLY-CHAIN.md](docs/SECURITY-SUPPLY-CHAIN.md)).
3. Créer le certificat de signature stable : `make codesign-cert` (sans lui, l'accès complet au disque est perdu à chaque mise à jour ; crée aussi les secrets CI `MACOS_SIGN_P12*`).
4. Ajouter le secret `ABUSECH_AUTH_KEY` (gratuit, voir [INSTALL.md § 8](docs/INSTALL.md#8-secrets-github)), puis `git push` : la CI publie la base chaque nuit.
5. Construire le paquet : `make pkg` en local, ou télécharger le `.pkg` produit par la CI.
6. Installer : `make install` (ou double-clic sur `dist/Parabellum-<version>.pkg`).
7. Donner l'**Accès complet au disque** à `/Library/Application Support/Parabellum/bin/parabellumd` ([INSTALL.md § 6](docs/INSTALL.md#6-accès-complet-au-disque)).
8. Installer **uBlock Origin Lite** dans Chrome (Chrome Web Store) et Safari (App Store).
9. Vérifier : `parabellum status` (protection « active », base à jour).

## Commandes

| Commande | Effet |
|---|---|
| `make help` | Liste des cibles |
| `make build` / `make app` / `make pkg` | Compile / assemble `dist/Parabellum.app` / construit `dist/Parabellum-<version>.pkg` |
| `make install` / `make uninstall [PURGE=1]` | Installe le paquet / désinstalle (données gardées sauf `PURGE=1`) |
| `make codesign-cert` | Certificat de signature stable (une fois) : l'accès complet au disque survit aux mises à jour |
| `make test` / `make lint` | Tests Rust + Swift / fmt, clippy, shellcheck |
| `make dev-daemon` + `make dev-app` | Daemon sans root sous `.dev-root/` + app branchée dessus |
| `parabellum status` | État de la protection, de la base et des composants |
| `parabellum dns off` | Rend les DNS d'origine (secours : `sudo "/Library/Application Support/Parabellum/bin/restore-dns.sh"`) |
| `parabellum vpn import <lien>` / `vpn connect` / `vpn leak-test` | Importe un nœud (lien Shadowrocket, `.conf` WireGuard), connecte, teste les fuites |
| `parabellum guard` / `guard snapshots` | État de la garde comportementale, instantanés APFS |
| `parabellum privacy start` / `privacy requests` | Lance la campagne d'effacement RGPD, suit les demandes |
| `parabellum privacy visibility` | Ce qu'on peut trouver sur toi en ligne : quoi régler en premier, puis le score ([docs/VISIBILITY.md](docs/VISIBILITY.md)) |
| `parabellum privacy clean <fichiers>` | Copie sans métadonnées (GPS, EXIF, auteur) |
| `parabellum document convert <fichier.pdf>` | Copie en images d'un PDF suspect, à côté de l'original |
| `parabellum travel on` / `sudo parabellum travel off` | Mode Voyage : active / rétablit les réglages d'avant |
| `sudo parabellum high-risk on` / `sudo parabellum high-risk off` | Mode Haut risque : mode Voyage plus strict (connexions entrantes, USB) / rétablit les réglages d'avant ([détails](docs/HIGH-RISK.md)) |
| `open "parabellum://scan/downloads"` | Liens d'automatisation : `scan?path=…`, `scan/downloads`, `vpn/connect\|disconnect`, `travel/on\|off`, `pause?minutes=15`, `resume`, `update`, `open/<section>` (liste prête à copier dans Réglages > Raccourcis ; ce qui réduit la protection demande le mot de passe) |

## Couverture du cahier des charges

État visé par la v0.1. Chaque ligne se valide sur le Mac avec le critère de sortie de la phase correspondante.

| ID | Exigence | Priorité | Statut | Comment |
|---|---|---|---|---|
| F1 | Scan à la demande fichier, dossier, DMG/PKG | Must | Couvert | Hash + YARA-X + `clamscan` ; DMG montés en lecture seule, PKG dépaquetés |
| F2 | Scan auto des téléchargements et volumes externes | Must | Couvert | FSEvents sur les dossiers surveillés ; volume monté = scan automatique |
| F3 | MAJ quotidienne auto, vérifiée par signature | Must | Couvert | Bundle nocturne minisign, bascule atomique, rollback ; `freshclam` quotidien |
| F4 | Nouvelles persistances (LaunchAgents/Daemons, login items) | Must | Couvert | Moniteur de persistance + osquery, alerte dans l'app |
| F5 | Quarantaine réversible | Must | Couvert | Restauration exacte (chemin, droits, propriétaire) ; suppression = action explicite |
| F6 | Temps réel Endpoint Security, blocage à l'exécution | Should | Partiel | `eslogger` observe, Parabellum analyse et met en quarantaine juste après. Le blocage avant exécution exige l'entitlement ES (compte développeur payant) |
| F7 | Blocage URLs/domaines malveillants | Should | Couvert (domaines) | URLhaus, ThreatFox, Hagezi TIF dans le DNS local ; pas de filtrage d'URL complète |
| F8 | Rapport hebdo | Could | Couvert | Menaces, MAJ, faux positifs signalés, requêtes DNS bloquées |
| F9 | Score de réputation combiné | Could | Partiel | Signature Apple, Team ID de confiance, notarisation, score ML ; pas de prévalence communautaire (aucun fichier ne quitte le Mac) |
| F10 | Pubs et trackers dans Safari | Must | Délégué | uBlock Origin Lite (App Store), état vérifié. Pas d'extension maison : sans compte payant, Safari la désactive à chaque lancement |
| F11 | Pubs et trackers dans Chrome (MV3) | Must | Délégué | uBlock Origin Lite (Chrome Web Store), mis à jour par le store |
| F12 | Blocage DNS global | Should | Couvert | dnscrypt-proxy + listes fusionnées ; désactivé par défaut ; DNS d'origine rendus si le résolveur tombe |
| F13 | Pubs YouTube (best-effort) | Should | Délégué | Règles YouTube de uBO Lite ; le DNS seul ne suffit pas (mêmes domaines que les vidéos) |
| F14 | VPN avec kill switch et tests de fuite | Should | Couvert | sing-box (TUN, route stricte) ou VPN macOS via `scutil --nc` ; ancre pf retirée si le daemon s'arrête |
| F15 | Détection des vols de données (infostealers) | Must | Couvert | Règles sur les événements `eslogger` + LOLBins ; jamais sur un binaire Apple ou un Team ID de confiance |
| F16 | Anti-rançongiciel | Should | Couvert | Leurres, rafales d'écritures, suspension, instantanés APFS |
| F17 | Effacement des données chez les courtiers (type Incogni) | Should | Couvert | Courriers RGPD en brouillons Mail ou par SMTP, suivi des délais, plainte CNIL |
| F18 | Fuites, mots de passe compromis, alias, métadonnées | Could | Couvert | XposedOrNot/HIBP, Pwned Passwords (k-anonymat), addy.io/SimpleLogin, nettoyage natif + exiftool |

## Sécurité et vie privée

- Aucun fichier ne quitte le Mac. Recherche de hash VirusTotal en option (opt-in), jamais le fichier.
- Profil VPN, identité RGPD et secrets (mot de passe SMTP, clés API) stockés par le daemon, lisibles par root seulement, masqués dans l'app ; les afficher ou les modifier demande une autorisation administrateur.
- Fuites : seule l'adresse e-mail est envoyée au service ; Pwned Passwords ne reçoit que 5 caractères de l'empreinte SHA-1.
- Binaires signés avec hardened runtime, par un certificat local auto-signé (`make codesign-cert`) ou ad hoc ; seule exception : mémoire exécutable pour YARA-X dans `parabellumd`.
- Base de menaces et composants tiers vérifiés par signature avant usage.
- Le daemon tourne en root : appels d'outils système par chemin absolu, entrées bornées, socket réservé au groupe admin.

## Licence

MIT (voir `Cargo.toml`). Les composants tiers gardent leur licence (ClamAV GPL-2.0, osquery Apache-2.0/GPL-2.0, dnscrypt-proxy ISC, sing-box GPL-3.0, LuLu et uBlock Origin Lite GPL-3.0, autres outils Objective-See : voir leur dépôt) les listes de courtiers leurs licences (Datenanfragen CC0, Eraser MIT) et les listes de blocage leurs conditions d'usage : à relire avant toute diffusion.
