# Mode Haut risque

Un niveau plus strict du mode Voyage, pour les personnes visées personnellement : journalistes, militants, élus.
Il réduit les façons d'atteindre le Mac par le réseau et par l'USB. Il gêne certains usages, d'où son nom.

```sh
sudo parabellum high-risk on     # active, ou réapplique
parabellum high-risk             # état et étapes à faire vous-même
sudo parabellum high-risk off    # rétablit les réglages d'avant
```

## Ce qu'il change

| Réglage | Mode Voyage | Mode Haut risque |
|---|---|---|
| VPN permanent et coupe-circuit (si un VPN est configuré), blocage DNS | oui | oui |
| Coupe-feu de macOS et mode furtif | oui | oui |
| Toutes les connexions entrantes refusées | en option | oui |
| Nouveaux claviers bloqués jusqu'à votre accord | non | oui |
| Nouveaux volumes externes démontés jusqu'à votre accord | non | oui |
| Analyse des volumes ; alertes clavier, USB, Thunderbolt et interface réseau | vos réglages | toujours actives |

Un volume concerné est une clé USB, un disque externe ou une carte SD jamais approuvés. Les images disque, les
dossiers chiffrés de Parabellum, les partages réseau et les disques internes ne sont jamais démontés. Pour utiliser un
volume : l'approuver dans « Périphériques », puis le rebrancher.

Débrancher puis rebrancher un clavier ou un volume bloqué ne le libère pas : il est bloqué de nouveau. Un appareil
approuvé comme souris qui se met à agir comme un clavier doit être approuvé de nouveau.

L'état du mode est vérifié environ toutes les minutes : ce qui n'est plus actif est signalé par « Plus en vigueur », ce que macOS ne
laisse pas lire par « Non vérifiable ». Un clavier qui n'a pas pu être bloqué donne une alerte importante.

Il ne s'active jamais tout seul. L'app l'active sans mot de passe, la ligne de commande demande `sudo`. Une alerte
annonce chaque activation. Depuis le mode Voyage, il s'ajoute sans perdre vos réglages d'origine.

## Ce qu'il ne change pas

- **Le mode Isolement d'Apple** : aucune app ne peut l'activer. Réglages Système > Confidentialité et sécurité >
  Mode Isolement > Activer. Le Mac redémarre. À activer aussi sur l'iPhone et l'iPad. Il bloque notamment la plupart
  des pièces jointes de Messages, certaines techniques du web et les appels FaceTime d'inconnus : des sites peuvent
  mal s'afficher ([Apple](https://support.apple.com/en-us/105120)).
- **Les accessoires** (portables avec puce Apple) : Réglages Système > Confidentialité et sécurité > Accessoires >
  « Toujours demander ». macOS demande alors votre accord avant de donner accès à tout accessoire
  ([Apple](https://support.apple.com/en-us/102282)).
- **Les partages** (SSH, partage d'écran…) ne sont pas désactivés : le coupe-feu refuse leurs connexions entrantes tant
  que le mode est actif, et l'app liste ceux qui restent allumés.

## Deux exceptions

- **Clé VPN choisie comme sortie** et encore valable ([VPN-KEY.md](VPN-KEY.md)) : elle doit joindre le Mac, donc les connexions entrantes
  restent permises. Le coupe-feu et le mode furtif restent actifs. Si vous choisissez une clé alors que tout est déjà
  bloqué, elle ne pourra pas se connecter : désactivez le mode, puis réactivez-le.
- **Mac sans clavier intégré** : le blocage des claviers n'est activé que si un clavier approuvé est connecté et qu'aucun
  clavier connecté n'est en attente d'accord. Sinon vous pourriez ne plus pouvoir taper votre mot de passe. Connectez
  votre clavier, approuvez-le dans « Périphériques », puis relancez l'activation. Une fois le blocage actif, un
  avertissement nomme le clavier approuvé dont vous dépendez.

Même une fois le blocage actif, un nouveau clavier reste utilisable s'il n'y a ni clavier intégré ni clavier approuvé
connecté : une alerte importante le signale. Un clavier que vous avez bloqué vous-même reste bloqué dans tous les cas.

Chaque exception est affichée en avertissement.

## Avec le mode Tor

Le VPN et le [mode Tor](TOR-MODE.md) s'excluent. Si le mode Tor est actif, le mode Haut risque applique tout le reste
et laisse le VPN de côté ; les clés VPN sont alors en pause, donc les connexions entrantes sont refusées même si l'une
d'elles est choisie comme sortie. Après l'arrêt du mode Tor, désactivez puis réactivez le mode Haut risque pour ajouter
le VPN. Dans l'autre sens, si le mode Haut risque a activé le VPN, désactivez-le, activez le mode Tor, puis
réactivez-le.

## Désactiver

`sudo parabellum high-risk off`, ou `sudo parabellum travel off` : c'est le même retour arrière. Chaque réglage reprend sa
valeur d'avant le mode Voyage, sauf ceux que vous avez modifiés entre-temps. Un clavier bloqué pendant le mode le
reste après la désactivation, jusqu'à ce que vous l'approuviez. Le rebrancher ne le libère que si le blocage des
nouveaux claviers est désactivé et que vous ne l'avez pas bloqué vous-même.

## Limites

- Sur un Mac sans clavier intégré, un clavier piégé branché quand le vôtre est éteint n'est donc pas bloqué. Et tout
  appareil qui se présente comme un clavier (clé de sécurité, lecteur de codes) compte comme un clavier.
- Le blocage des claviers est fait au mieux et n'a pas été essayé sur du matériel réel. macOS peut le refuser, et un
  clavier piégé peut avoir le temps d'envoyer quelques touches.
- macOS monte un volume avant que Parabellum ne le démonte : il est accessible un court instant. Si le démontage
  échoue, une alerte le dit et le volume est analysé.
- Un appareil est reconnu à ce qu'il déclare (numéro de série, identifiant du volume) : une copie exacte d'un appareil
  approuvé passe pour lui. Un volume sans identifiant propre ne peut pas être approuvé. Pour l'utiliser,
  désactivez le mode ou l'option de démontage. Une copie du clavier intégré, elle, est bloquée.
- Renommer un volume monté ne le fait pas démonter. S'il a été démonté puis remonté ailleurs par un autre programme
  entre deux vérifications, il peut passer pour renommé.
- Seuls les volumes montés dans `/Volumes`, là où macOS les monte de lui-même, sont surveillés.
- Un volume déjà monté à l'activation ou au démarrage de Parabellum (Mac allumé avec la clé branchée) n'est pas
  démonté : ses fichiers peuvent être en cours d'utilisation. Il est nommé dans un avertissement ou une alerte.
- Si macOS ne dit pas à temps de quel type de volume il s'agit, celui-ci reste accessible ; il est analysé et signalé.
  Parabellum redemande à intervalles espacés : s'il est identifié plus tard comme externe et non approuvé, il est alors
  démonté.
- Le mode ne protège pas d'un logiciel espion déjà installé, ni d'une faille de macOS avant sa mise à jour.
