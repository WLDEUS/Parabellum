# Clé VPN

Une clé USB qui, lancée sur un autre ordinateur avec l'accord de son propriétaire, fait de cet ordinateur la
sortie Internet du Mac. Rien n'est installé sur l'ordinateur distant et rien ne s'y lance tout seul : la
personne ouvre un fichier, lit ce qui va se passer, tape « oui », puis le code de la clé.

## Comment ça marche

```
Mac (Parabellum)                                    ordinateur distant (clé branchée)
sing-box (TUN) -> 127.0.0.1:1708x -> sshd dédié <== connexion SSH sortante == ssh -R (déjà présent)
                                                                               -> Internet
```

- L'ordinateur distant ouvre une connexion SSH **sortante** vers le Mac, avec le client OpenSSH déjà présent
  sur macOS, Windows 10/11 et la plupart des Linux. Aucun programme n'est livré sur la clé, seulement des
  scripts lisibles.
- Le Mac reçoit cette connexion sur un `sshd` dédié, lancé par le daemon sous le compte sans privilèges
  `_sshd`, jamais en root. Il ne donne ni terminal, ni commande, ni accès au Mac : seulement l'ouverture d'un
  mandataire (proxy) SOCKS5 sur `127.0.0.1`.
- Ce mandataire est utilisable seul, par exemple dans les réglages d'un navigateur, ou comme sortie du VPN :
  tout le trafic passe alors par la clé et le coupe-circuit s'applique.

Le port d'écoute (8822 par défaut) n'est ouvert que s'il existe au moins une clé valide.

## Mise en route

Lancer `sudo` avec le chemin complet : un programme malveillant peut placer un faux `parabellum` ailleurs.

```sh
PB="/Library/Application Support/Parabellum/bin/parabellum"
```

1. Sur la box, rediriger le port TCP 8822 vers le Mac. Inutile si les deux ordinateurs sont sur le même
   réseau : donner alors l'adresse locale du Mac à la création de la clé.
2. `sudo "$PB" vpn key create Bureau --to /Volumes/MACLE`, ou l'écran VPN de l'app. Noter le code : il
   n'est affiché qu'une fois. Le transmettre séparément de la clé.
   Ajouter `--once` pour une clé à usage unique, `--guest` pour une clé invité (voir plus bas) ; `--days N`
   change la validité.
3. Sur l'autre ordinateur, ouvrir le dossier `Cle-VPN` et lancer le fichier de démarrage de son système.
4. `sudo "$PB" vpn key` montre la sorte de chaque clé et son état (en attente, connectée, utilisée) ; `sudo "$PB" vpn key use <id>` puis `parabellum vpn connect`.

Pour arrêter, côté distant : Ctrl-C ou fermer la fenêtre. Sur macOS et Linux, retirer la clé suffit aussi.

## Clé à usage unique

Une clé de sortie peut être créée à usage unique ; une clé invité l'est toujours. Validité par défaut : 1 jour.

- La première connexion réussie consomme la clé : elle est refusée ensuite, même avec son code. La connexion en cours
  continue jusqu'à sa fin, la révocation ou l'expiration de la clé. Le lanceur ne se reconnecte pas : une connexion
  perdue demande une nouvelle clé.
- L'utilisation est lue dans le journal du `sshd` dédié, une fois par seconde tant qu'une clé attend. Elle est notée
  de deux façons (liste des clés et fichier marqueur) : une seule suffit pour que la clé reste refusée après un
  plantage. Si aucune des deux n'est possible, l'accès de toutes les clés est fermé.
- Deux connexions avec la même clé avant son retrait (vol, copie) : toutes les connexions sont coupées, la clé est
  consommée et l'état le signale.
- Une clé utilisée reste dans la liste jusqu'à son expiration, puis disparaît seule.
- **Révoquer une clé coupe toutes les connexions, donc aussi la session à usage unique d'une autre clé**, qui ne peut
  pas revenir. L'expiration d'une clé encore connectée et l'arrêt de Parabellum font de même. Créer une clé, ou en
  utiliser une, ne coupe personne.

## Clé invité

Dans l'autre sens : l'ordinateur où l'on branche la clé navigue **à travers le Mac**, dans une fenêtre de navigateur à
part, sans pouvoir joindre le Mac ni son réseau local.

```
ordinateur de l'invité                                  Mac (Parabellum)
navigateur à part -> 127.0.0.1:xxxxx == ssh -L ==> sshd dédié -> 127.0.0.1:17090 (mandataire filtré)
                                                                          -> VPN s'il est connecté, sinon connexion du Mac
```

La créer : `sudo "$PB" vpn key create Ami --to /Volumes/MACLE --guest`. Elle ne peut pas être choisie comme sortie
(`vpn key use` la refuse).

- La clé ne permet qu'une chose : se connecter au mandataire `127.0.0.1:17090`. Ni terminal, ni commande, ni port
  ouvert sur le Mac, ni autre destination. Une clé de sortie, elle, ne peut pas joindre ce mandataire. En dehors de la
  validité d'une clé invité, `sshd` refuse toute connexion vers le Mac.
- Le mandataire est une seconde instance de sing-box, sans privilèges, sous un compte différent de celui de `sshd`
  (`nobody`). Il ne tourne que tant qu'une clé invité peut se connecter ou est connectée. Sans sing-box, la création
  de la clé échoue et dit quoi installer.
- Il résout les noms sur le Mac, puis refuse toute adresse qui n'est pas publique (le Mac, le réseau local, lien
  local, 100.64.0.0/10, multidiffusion…), ainsi que les adresses publiques connues du Mac. Le filtre porte sur
  l'adresse réellement jointe : un nom qui change d'adresse entre-temps ne le contourne pas.
- **IPv6 est refusé en entier** : le Mac et les appareils de la maison y ont souvent une adresse publique.
- UDP est refusé.
- Le mandataire ne note rien des sites visités. Mais les noms sont résolus par le Mac : avec le filtrage DNS de
  Parabellum, les noms bloqués sont écrits dans son journal (`blocked.log`), et tous les noms demandés passent par le
  daemon, qui les garde en mémoire comme ceux du Mac.
- Sur macOS, il est enfermé dans un bac à sable Seatbelt (`crates/pb-vpn/src/vpnkey/invite.sb`) : aucune écriture, aucun
  autre programme, aucun service du Mac par `localhost` à part la résolution de noms. Si le profil est refusé, il ne démarre pas et la
  clé invité n'est pas acceptée. Seatbelt ne sait pas désigner le réseau local, ni donc le Mac par son adresse de
  réseau local : c'est la configuration de sing-box, seule, qui les refuse.
- Le trafic suit la route du Mac : par le VPN quand il est connecté, bloqué par le coupe-circuit quand le VPN tombe. La
  connexion SSH de l'invité, elle, reste permise par le coupe-circuit.

Sur l'ordinateur de l'invité, le lanceur explique ce qui va se passer, demande « oui » puis le code, et ouvre Chrome,
Edge, Brave, Chromium ou Firefox avec un **profil temporaire** : jamais le profil habituel. Sans navigateur utilisable
(ceux installés par snap ne le sont pas), il affiche les réglages à saisir. Navigateur quitté, Ctrl-C, clé retirée ou
connexion perdue : tout s'arrête et le profil est effacé.

## Clé perdue ou volée

Ce que contient la clé :

| Donnée | Risque |
|---|---|
| Clé privée SSH, chiffrée par le code | Inutilisable sans le code (16 caractères tirés au hasard) |
| Adresse du Mac et port | **Lisible par qui trouve la clé** : c'est souvent l'adresse IP du domicile |
| Clé publique du Mac | Aucun secret |

Le nom donné à la clé n'y figure pas, ni aucun nom de personne.

Quoi faire : `sudo "$PB" vpn key revoke <id>` ou « Révoquer » dans l'app. La clé est refusée tout de suite
et la connexion en cours est coupée. Sans intervention, une clé expire d'elle-même (90 jours par défaut, un an
au plus). La clé privée et le code ne sont conservés nulle part sur le Mac : une clé perdue ne se recopie pas,
on en crée une autre.

Avec la clé **et** son code, un voleur peut se faire passer pour l'ordinateur de sortie jusqu'à la révocation : il
verrait les sites visités par le Mac (pas le contenu HTTPS). Il n'obtient aucun accès au Mac ni au trafic passé.

**Clé à usage unique ou invité perdue** : déjà utilisée, elle ne vaut plus rien. Pas encore utilisée, la révoquer. Avec
le code, un voleur aurait une seule connexion : celui d'une clé invité naviguerait avec l'adresse Internet du Mac, sans
accès au Mac ni au réseau local. Si la personne prévue trouve sa clé « déjà utilisée », quelqu'un d'autre s'en est
servi : révoquer la clé coupe cette connexion.

## Limites

- **La sortie voit la destination du trafic**, comme tout serveur VPN, et l'adresse du Mac est connue d'elle. Ce
  n'est pas un outil d'anonymat à lui seul : les sites voient l'adresse de l'ordinateur distant, dont le
  propriétaire est facile à retrouver. C'est lui qui répond de ce qui sort de chez lui.
- Le Mac peut joindre le réseau local de l'ordinateur distant et les services de cet ordinateur lui-même, même
  ceux qui n'écoutent que chez lui. Le lanceur l'annonce avant de démarrer. À travers le VPN, Parabellum refuse
  ces adresses privées ; le mandataire utilisé directement ne les refuse pas.
- Le mandataire local n'a pas de mot de passe : tout programme du Mac peut s'en servir tant que la clé est
  branchée. À l'inverse, un programme malveillant déjà présent sur le Mac peut occuper son port quand la clé part
  et recevoir ce qui était destiné à la clé (sites visités, pas le contenu HTTPS). Parabellum vérifie le compte
  qui tient le port toutes les 5 secondes, coupe alors le tunnel et le signale.
- Si la clé ne s'est pas connectée dans les 45 s qui suivent l'activation du coupe-circuit, celui-ci est retiré
  avec une alerte et le trafic sort normalement, sans la clé, jusqu'à son retour.
- TCP seulement : l'UDP est refusé, et les navigateurs repassent de HTTP/3 à HTTP/2. Les appels vidéo et les
  jeux peuvent ne pas fonctionner. Avec le blocage DNS, seuls les serveurs DNS en DoH fonctionnent.
- Le Mac doit être joignable : une box sans redirection de port, un partage de connexion mobile ou le blocage
  de toutes les connexions entrantes (mode Voyage) empêchent la clé de se connecter.
- Windows : retirer la clé n'arrête pas le partage, il faut fermer la fenêtre, et le code est redemandé à
  chaque reconnexion.

Clés invité :

- **Le trafic de l'invité apparaît comme venant du propriétaire du Mac**, qui en répond. Sans VPN connecté, il sort par
  la connexion du domicile. N'en donner qu'à une personne de confiance.
- Le propriétaire du Mac, son fournisseur d'accès ou son VPN voient les sites visités (pas le contenu HTTPS).
- Le réseau local et les services du Mac ne sont refusés que par sing-box : si l'invité y trouvait une faille, il
  pourrait les joindre, comme un appareil de la maison.
- Seule la fenêtre ouverte par le lanceur est couverte ; les autres programmes gardent leur connexion habituelle. Un
  navigateur géré par une entreprise peut imposer son propre mandataire et ignorer celui de la clé.
- Tant que la session dure, tout programme de l'ordinateur de l'invité peut utiliser le port local du lanceur, et tout
  programme du Mac le port 17090 (sans rien y gagner ; avec le mode Tor il y gagnerait, donc les deux s'excluent : voir
  `TOR-MODE.md`).
- Les sites accessibles seulement en IPv6 ne s'ouvrent pas ; sur un réseau sans IPv4, rien ne s'ouvre.
- Course : une copie de la clé, avec son code, peut se connecter dans la seconde qui sépare la première connexion du
  retrait. Tout est alors coupé.
- Un invité n'ouvre aucun port sur le Mac : seul le journal prouve qu'il est venu. Si le disque est presque plein
  (moins de 64 Mo libres), la clé en attente est donc retirée et comptée comme utilisée.
- Si l'adresse publique du Mac n'est pas encore connue (jamais mesurée sur ce réseau), elle n'est pas refusée : l'invité
  peut alors joindre ce que la box expose déjà à tout Internet.
- Windows : fermer la fenêtre du lanceur coupe la connexion mais laisse le navigateur ouvert, sans accès ; son profil est
  effacé au prochain lancement d'une clé.
- **Pas vérifié sur un vrai Mac** : quand le VPN est actif sur le Mac, les réponses de `sshd` à l'invité doivent
  repartir par la connexion d'origine et non par le tunnel. Si l'invité ne se connecte pas dans ce cas, couper le VPN
  le temps de sa session, ou se connecter depuis le même réseau local.
