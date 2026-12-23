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
3. Sur l'autre ordinateur, ouvrir le dossier `Cle-VPN` et lancer le fichier de démarrage de son système.
4. `sudo "$PB" vpn key` montre si la clé est branchée ; `sudo "$PB" vpn key use <id>` puis `parabellum vpn connect`.

Pour arrêter, côté distant : Ctrl-C ou fermer la fenêtre. Sur macOS et Linux, retirer la clé suffit aussi.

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
