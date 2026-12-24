# Mode Tor par application

Les apps choisies passent par Tor. Si Tor tombe, elles n'ont plus Internet ; elles ne repassent jamais en direct.
Le reste du Mac garde sa connexion normale.

**Ce que ce mode ne fait pas** : il cache l'adresse IP, pas l'identité. Un navigateur ordinaire reste reconnaissable
(taille d'écran, polices, extensions, cookies) et un compte ouvert dit qui vous êtes. Une personne réellement en
danger doit utiliser [Tor Browser](https://www.torproject.org/download/).

## Comment ça marche

```
app choisie ──┐
autre app ────┤→ TUN → sing-box (root) ─┬─ app choisie → SOCKS 127.0.0.1 → client Tor (Arti, compte nobody) → Tor
              │                         ├─ autre app → Internet, en direct
              │                         └─ connexion dont l'app est inconnue → Tor
noms (DNS) ───┴→ dnscrypt-proxy (listes de blocage) → sing-box : adresse factice, rien ne sort
```

- **Tri par app** : sing-box demande au noyau quel programme a ouvert chaque connexion et compare son chemin au
  dossier de l'app choisie. En cas de doute, la connexion part dans Tor, jamais en direct.
- **Noms de sites** : sur macOS, c'est un service commun (`mDNSResponder`) qui résout les noms pour toutes les apps, donc on ne
  peut pas savoir laquelle demande. Chaque nom reçoit donc une adresse factice (198.19.0.0/16), sans que rien
  sorte du Mac. À la connexion, l'app est connue : le nom part dans Tor pour une app choisie, ou est résolu par
  DNS chiffré (Quad9) pour les autres. Les questions autres que A et AAAA partent dans Tor.
- **Circuits séparés** : chaque app a ses propres circuits Tor ; deux apps choisies ne sortent pas ensemble.
- **UDP** : Tor ne transporte que TCP. L'UDP des apps choisies est refusé (les navigateurs repassent de HTTP/3 à
  HTTP/2 ; appels vidéo et jeux ne marchent pas).
- **Coupe-circuit** : des règles pf (ancre `com.apple/240.ParabellumTor`) n'autorisent la sortie directe qu'à root. Si sing-box
  s'arrête, tout le Mac perd Internet jusqu'à son redémarrage, quelques secondes plus tard : c'est voulu, sinon les
  apps choisies sortiraient en direct.

## Règles de sûreté

1. Aucun repli : ni sing-box ni le client Tor n'ont de chemin direct pour une app choisie.
2. Le coupe-circuit est posé avant que sing-box démarre, et retiré seulement par « Désactiver ». Un arrêt, un plantage
   ou une mise à jour du daemon le laissent en place. Au démarrage du Mac, le daemon le repose en premier.
3. Exception, au premier essai seulement : si le tunnel ne s'ouvre pas en 45 s, l'activation est annulée et le dit.
4. Le port du client Tor est ouvert une fois par le daemon, qui le garde : quand le client Tor s'arrête, aucun autre
   programme ne peut prendre sa place.
5. Aucun nom de site n'est écrit sur le disque : journal de sing-box limité aux erreurs fatales, journaux de requêtes de
   dnscrypt-proxy coupés pendant le mode Tor.
6. Le client Tor tourne sans privilèges, dans un profil Seatbelt : pas d'autre fichier que son dossier.

## Ce qui est refusé ou à savoir

- **VPN** : le mode Tor et le VPN de Parabellum s'excluent. Un VPN macOS connecté empêche l'activation.
  Les clés VPN aussi : tant qu'une clé est valable ou connectée, l'activation est refusée, parce qu'une app choisie pourrait
  sortir par son relais local. Il faut d'abord révoquer la clé, et en créer une est refusé tant que le mode Tor est actif.
  Si une clé valable existe quand même (restauration, mise à jour), elle reste en pause jusqu'à la désactivation.
- **Blocage DNS** : obligatoire, le mode Tor l'active. Pendant ce temps le relais DNS privé ne sert pas.
- **Apps d'Apple** (Safari, Mail…) : refusées. Leur trafic passe par des services communs du système. Tor Browser est refusé
  aussi : il a déjà son Tor.
- **Apps qui affichent des pages avec WebKit** : leur trafic web sort par un service commun d'Apple
  (`com.apple.WebKit.Networking`). S'il y en a une dans la liste, ce service passe entièrement par Tor, donc Safari aussi.
  L'app l'annonce.
- **Programmes lancés hors du dossier de l'app** (`git` par un éditeur, mises à jour, jeux Steam) : ils sortent **en
  direct**. Parabellum cherche les programmes enfants toutes les 5 s et prévient, mais après coup.
- **Téléchargements en arrière-plan** confiés à macOS (`nsurlsessiond`) et notifications (`apsd`) : en direct.
- **Pisteurs cachés derrière un alias DNS (CNAME)** : non bloqués pendant le mode Tor, parce que les noms ne sont plus résolus sur
  le Mac. Les listes de blocage continuent de s'appliquer au nom demandé.
- **Détection des domaines suspects par le modèle local** : elle ne reçoit aucun nom pendant le mode Tor.
- **App déplacée ou remplacée pendant qu'elle tourne** : ses connexions peuvent sortir en direct une dizaine de secondes, le temps
  que Parabellum le remarque (10,5 s mesurées sur macOS 15).
- **Réseau local** : joignable en direct par toutes les apps, sauf le DNS de la box.
- **Apps déjà ouvertes** : les quitter et les rouvrir après l'activation.
- **Wi-Fi à portail captif** (hôtel, gare) : désactiver le mode Tor pour se connecter au portail.
- **Fournisseur d'accès** : il voit que Tor est utilisé. Les ponts ne sont pas encore gérés.
- **Noms locaux** (`box.lan`) : non résolus, comme avec le blocage DNS. Les noms `.local` marchent.
- **Programmes root** : non couverts par le coupe-circuit.
- `nobody` sert aussi à ClamAV et dnscrypt-proxy : un de ces programmes piraté pourrait arrêter le client Tor (les apps sont
  alors bloquées) ou lire quels relais d'entrée il utilise.

## Commandes

```sh
parabellum tor status
sudo parabellum tor add /Applications/Firefox.app
sudo parabellum tor remove /Applications/Firefox.app
sudo parabellum tor on
sudo parabellum tor off
```

La ligne de commande demande `sudo` parce que n'importe quel programme peut la lancer. Dans l'app, activer le mode et
ajouter une app se font sans mot de passe ; désactiver et retirer une app le demandent. Sans `sudo`, `status` masque les
noms des apps.

Service en panne et Internet bloqué : `sudo parabellum tor off` fonctionne aussi sans lui. La commande arrête le service,
retire le coupe-circuit, désactive le mode dans la configuration et relance le service. Redémarrer le Mac ou vider l'ancre
pf à la main ne suffit pas : le service repose les règles à chaque démarrage, même si la configuration est perdue.

## Contrat technique

### Configuration (`[tor]`)

`enabled = false`, `apps = []` (32 chemins absolus de `.app` au plus). `Config::validate` refuse `tor.enabled` si `dns.enabled`
est faux, si `vpn.mode` n'est pas `off` ou si la liste est vide.

### Client Tor : `parabellum tor-proxy` (commande cachée)

- Entrée standard : socket TCP d'écoute déjà ouverte sur 127.0.0.1. Arguments : `--state-dir`, `--status-file`. Refuse root.
- SOCKS5, `CONNECT` seulement, avec nom/mot de passe obligatoire (RFC 1929) : le nom d'utilisateur choisit les circuits, le mot
  de passe est ignoré. Domaine, IPv4, IPv6 ; `.onion` accepté.
- Fichier d'état réécrit par renommage à chaque changement et toutes les 5 s :
  `{"v":1,"pid":…,"updated":…,"percent":0-100,"ready":bool,"blocked":"texte ou null"}`.
- N'écrit ni ne journalise aucune destination.

### Configuration sing-box

Testée telle quelle sur macOS 15 avec sing-box 1.14.11 (décembre 2026). Ordre des règles, le premier qui correspond gagne :

1. entrée `dns-in` (`direct`, 127.0.0.1:17053) → `hijack-dns` ; port 53 → `hijack-dns`
2. `/usr/sbin/mDNSResponder` → rejet (un profil DNS chiffré de macOS contournerait sinon l'adresse factice) ; chemin exact de
   notre dnscrypt-proxy → rejet (il ne parle qu'à 127.0.0.1 ; un ancien proxy encore en mode direct ne laisse rien sortir)
3. chemin exact du client Tor → `direct`
4. pour chaque app : UDP → rejet ; reste → sa sortie SOCKS (`app-N`)
5. `/usr/libexec/trustd` (vérifie les certificats des sites visités) et, si besoin, WebKit : UDP → rejet ; reste → Tor (`system`)
6. `.onion` → rejet ; tout programme identifié → `direct` ; UDP → rejet
7. `final` : Tor (`rest`)

Règles DNS, dans l'ordre : noms locaux (sans point, suffixes non délégués comme `.lan` ou `.home.arpa`, zones inverses privées,
mais pas `.onion`) → NXDOMAIN sans rien envoyer ; A, AAAA, HTTPS et SVCB → adresse factice (réponse vide pour HTTPS et SVCB) ;
le reste → `dns-tor`.

Adresses factices : `rewrite_ttl` à 1 s, et une plage /18 différente à chaque démarrage (une adresse gardée en mémoire par une app
ne doit pas désigner un autre site). Serveurs : `dns-direct` (DoH 9.9.9.9), `dns-tor` (le même, à travers Tor, `final`).
TUN : 198.18.0.1/30 et une adresse IPv6, toutes les routes, réseau local compris.

Correspondance d'une app : `^(/System/Volumes/Data)?<chemin>/` ou une copie déplacée par macOS
(`/AppTranslocation/<id>/d/<Nom>.app/`).

### Règles pf

```
pass quick on lo0 all
pass quick on <TUN de sing-box> all        # seulement le nôtre, pas ceux d'autres VPN
<DHCP et découverte de voisins : mêmes lignes que le coupe-circuit du VPN>
pass out quick proto { tcp udp } all user root
block return out quick proto { tcp udp } to any port { 53 853 }
<réseau local : mêmes lignes que allow_lan>
block return out quick all
```

### dnscrypt-proxy pendant le mode Tor

`offline_mode = true`, `cache = false`, `forwarding_rules` avec la seule ligne `. 127.0.0.1:17053`, ni `query_log` ni journal des noms
bloqués. Les listes de blocage restent appliquées, avant le renvoi.
