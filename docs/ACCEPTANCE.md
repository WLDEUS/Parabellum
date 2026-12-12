# Spécification macguard → Parabellum, et tests d'acceptation

La spécification « macguard » (12 déc. 2026) décrivait un antivirus Rust plus léger pour ce Mac. Parabellum
faisait déjà la plupart de ce qu'elle demandait. Ce document dit ce qui a été repris et comment le vérifier.

## Ce qui existait déjà

| macguard | Parabellum |
|---|---|
| FSEvents + délai de 2 s, fichiers > 200 Mo seulement hachés | `pb-monitor` (FSEvents + eslogger), délai 2 s / 30 s max, `scan.max_file_size_mb` |
| ClamAV + YARA, DMG / PKG / ZIP, cache par SHA-256 + version de la base | `pb-engine` (+ hash DB, ML, signature Apple), `verdict_cache` |
| Quarantaine réversible, jamais de suppression automatique | `pb-engine::quarantine`, `parabellum quarantine list/restore/delete` |
| Persistance : LaunchAgents/Daemons, BTM, cron, periodic, profils shell, extensions | `pb-monitor::persistence` (et plus : kexts, profils, extensions système…) |
| DNS local, listes StevenBlack / OISD, liste blanche, fail-open | `pb-dns` (dnscrypt-proxy, Hagezi/OISD/StevenBlack, restauration des DNS d'origine) |
| Mises à jour quotidiennes vérifiées, retour arrière | `pb-updater` (bundle minisign, `previous`), freshclam |
| Barre de menus, notifications avec actions | app SwiftUI |

## Ce qui a été ajouté

| macguard | Ajout |
|---|---|
| « Un fichier malveillant ne rencontre jamais du code root » | **Processus d'analyse isolé** (`scan.isolation`, ferme l'écart O1) |
| clamd chargé à la demande, déchargé après 10 min | **clamd à la demande** (`scan.clamav_engine = "clamd"`, `scan.clamd_idle_minutes`) |
| Mail, `/tmp`, dossier temporaire de l'utilisateur ; `.git` / `node_modules` ignorés ; priorité aux téléchargements | `scan.watch_paths` (+ `$TMPDIR`), `scan.watch_skip_dirs`, file réservée aux fichiers `com.apple.quarantine` |
| Icône verte / orange / rouge | Icône à 3 états (rouge = menace ou service injoignable) et symbole distinct par état |
| Dernier succès par source, alerte après 3 jours | `StatusInfo.update_sources`, `warnings` |
| `macguard dns pause 10m` | `parabellum dns pause --minutes 10` / `dns resume`, `parabellum://dns/pause?minutes=10` |
| Tests d'acceptation | `bench/acceptance.py` |
| — | Widgets de bureau : « Parabellum », « Analyses et mises à jour », « Actions rapides » |

### Processus d'analyse isolé

`parabellumd --scan-worker` est lancé par le daemon. Il charge le moteur en root (base, règles, modèles),
crée `/private/tmp/parabellum-scan-<uid>-<id>`, passe à l'utilisateur de la console (`nobody` si personne
n'est connecté), entre dans un profil Seatbelt (`scanworker/sandbox.rs`) et seulement ensuite lit des
fichiers. Profil : aucun réseau sauf le socket de clamd, écriture seulement dans son dossier, exécution
limitée à pkgutil, codesign, spctl, taskpolicy, clamscan ; LaunchServices, presse-papiers, TCC et
Apple Events refusés.

Images disque : `hdiutil attach` ne se termine jamais dans un bac à sable (vu sur macOS 15). Le processus
demande donc au daemon de monter l'image : le daemon lance `hdiutil` **avec les droits du même
utilisateur, hors bac à sable** (comme un double-clic dans le Finder), point de montage obligatoirement
dans `<dossier du processus>/mnt`, puis le processus lit les fichiers montés dans son bac à sable. Le
daemon démonte tout ce qui reste si le processus meurt.

Le daemon traite chaque message du processus comme hostile : lignes bornées, types stricts, chemins de
rapport qui doivent appartenir à la demande (sinon ignorés : un processus compromis peut mentir sur un
verdict mais ne peut pas faire mettre en quarantaine `/etc/sudoers`).

Fichier que le processus ne peut pas lire :
- appartenant à root → moteur dans le daemon, chargé la première fois seulement (l'écrire demandait déjà root) ;
- sinon (par ex. un `chmod 000` posé par un programme de l'utilisateur) → empreinte seulement, jamais
  analysé en root.

Plantage pendant une analyse : nouvel essai sur un processus neuf ; deux plantages sur le même fichier →
`Evasion.ScannerCrash` (suspect, pas de quarantaine automatique). Au plus 6 redémarrages en 10 min.

Repli, seulement si le processus ne démarre pas du tout (avant d'avoir lu un fichier) : `sandbox` → `user`
(profil refusé par macOS) → `off` (moteur dans le daemon). L'état réel est dans `parabellum status`,
le tableau de bord (carte « Mises à jour et isolation ») et Réglages › Analyse.

### clamd à la demande

Lancé à la première analyse qui veut ClamAV, en `nobody`, sous `sandbox-exec` (repli sans profil s'il
refuse de démarrer). Dossier `/private/var/run/parabellum-clamd/` : `clamd.conf` réécrit à chaque
démarrage, `db/` = liens durs vers les signatures de freshclam et du bundle (rendues lisibles, `0644`),
`sock/clamd.sock`. Les fichiers lui sont envoyés en flux (`INSTREAM`) par le processus d'analyse : clamd
n'ouvre aucun fichier de l'utilisateur. Déchargé après `scan.clamd_idle_minutes` sans analyse, à l'arrêt du
daemon et avant le démarrage d'Ollama (le modèle attend si une analyse ClamAV tourne). Échec → `clamscan`
pendant 5 min, puis nouvel essai.

Valeurs par défaut changées : ClamAV en temps réel et pendant l'analyse complète (`scan.clamav_realtime`,
`full_scan.clamav`). Un `config.toml` existant garde ses valeurs : à changer dans Réglages.

## Lancer les tests

```sh
python3 bench/acceptance.py run          # A1–A7 (A1 et A6 demandent le mot de passe administrateur)
sudo python3 bench/acceptance.py kill    # A8 : kill -9 du daemon
python3 bench/acceptance.py soak --hours 24
```

Fiche de résultats : `bench-results/acceptance-<date>/scorecard.md`.

## Tests manuels

| Test | Comment | Attendu |
|---|---|---|
| Mise à jour sans réseau | Wi-Fi coupé, `parabellum update` | base précédente gardée, message d'erreur, pas de plantage ; après 3 jours, source « en retard » (orange) |
| Profil Seatbelt | `log show --last 10m --predicate 'sender == "Sandbox"' \| grep parabellumd` pendant une analyse de DMG / PKG | aucun refus ; sinon Réglages › Analyse › « Processus non privilégié seulement » et signaler le refus |
| Utilisateur du processus | `ps -axo user,pid,command \| grep -- --scan-worker` | ton utilisateur, jamais root |
| Désinstallation | `sudo scripts/uninstall.sh` | DNS d'origine, plus de tâche launchd, plus de `/private/var/run/parabellum-clamd` |
| Widgets | clic droit sur le bureau › Modifier les widgets › Parabellum | trois widgets ; « Pause DNS 10 min » ouvre une confirmation dans l'app |
