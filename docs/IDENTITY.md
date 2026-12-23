# Traces qui identifient le Mac

Ce que chaque observateur peut voir d'un Mac Apple Silicon, ce qui se change, et ce que Parabellum fait.
Vérifié le 23 décembre 2026. Règle de l'écran et de la CLI : ne jamais dire « anonyme » ou « masqué » pour
quelque chose qui est seulement réduit. Des gens peuvent dépendre de cette réponse.

## Ce que voit chaque observateur

| Observateur | Trace | Peut-on agir ? | Ce que fait Parabellum |
|---|---|---|---|
| Réseau local | Nom du Mac (DHCP, Bonjour, partage Windows) | **Changer** | Nom neutre « Mac », rétabli à la demande |
| Réseau local | Annonces Bonjour (services, modèle) | **Couper** (redémarrage requis) | Réglage documenté par Apple, en option |
| Réseau local | Adresse MAC Wi-Fi | **Changer**, par macOS 15 et suivants (« Adresse Wi-Fi privée ») | Vérifie l'adresse utilisée, ouvre le bon réglage |
| Réseau local | Adresse MAC Ethernet | Pas de façon fiable | Le dit, et signale un câble branché |
| Réseau local | Système et habitudes de trafic | Réduire seulement (VPN) | Le dit |
| Autour du Mac | Adresse Bluetooth, AirDrop | Couper | Mode Voyage |
| Sites web | Adresse IP | Cacher (VPN, Tor) ; le VPN la voit à la place du site | Page VPN |
| Sites web | Empreinte du navigateur (écran, puce graphique, polices, langue) | Réduire seulement | Conseils par navigateur, aucun réglage falsifié |
| Sites web | Comptes ouverts, cookies | Se déconnecter | Le dit |
| Apps installées | Numéro de série, UUID matériel, modèle de puce, adresses MAC, nom du compte | **Impossible à masquer** | Le dit |
| Apple | Numéro de série, compte Apple, services | **Impossible à masquer** | Le dit |

## Sources

- **Nom envoyé en DHCP** : code d'Apple, `bootp-534.100.6`, `IPConfiguration.bproj` (`add_host_name`,
  `computer_name_update`, `ServiceIsPrivacyRequired`). Le nom de l'ordinateur est envoyé s'il est valide en DNS,
  sinon le nom local. Rien n'est envoyé sur un Wi-Fi ouvert ; avec une adresse privée, au plus le type
  d'appareil. En Ethernet, et en Wi-Fi sécurisé sans adresse privée, le vrai nom part.
- **Nom Windows (NetBIOS)** : dérivé par macOS du nom local, un peu après lui (`configd`,
  `smb-configuration.c`), sauf s'il est fixé à la main (Réglages Système › Réseau › Détails › WINS) ou tiré du
  DNS inverse. Le nom effectif est lu dans `com.apple.smb.server.plist` : s'il reste différent, les noms ne sont
  pas annoncés neutres. `configd` l'écrit 5 s après le changement (`SMB_DEBOUNCE_DELAY`), jusqu'à une minute
  juste après le démarrage : le masquage attend environ 8 s.
- **Identifiant client DHCP** : saisi à la main dans les réglages réseau, il part tel quel vers la box.
  Parabellum ne le vérifie pas ; l'écran et la CLI le disent.
- **Bonjour** : `mDNSResponder(8)`, clé `NoMulticastAdvertisements` dans
  `/Library/Preferences/com.apple.mDNSResponder.plist`, puis redémarrage ; même réglage dans les guides CIS
  de macOS 15 et 26. Les annonces de proximité (AirDrop) sont coupées aussi (`mDNS_Register_internal`).
- **Adresse Wi-Fi privée** : <https://support.apple.com/en-nz/102509> et
  <https://support.apple.com/en-gw/guide/security/sec31e483abf/web>. macOS 15 et suivants, par réseau : Non,
  Fixe (défaut en WPA2 et mieux) ou Rotation (défaut sur réseau ouvert ou faible, nouvelle adresse toutes les
  deux semaines). Aucune commande publique pour la régler.
- **Safari 26** : protection contre l'empreinte (canvas, WebGL, audio, écran) active partout par défaut selon
  9to5Mac ; page d'Apple non trouvée.

## Pourquoi pas `ifconfig en0 ether …`

La commande n'est pas prise en charge par Apple. Des utilisateurs disent qu'elle marche en Wi-Fi sur macOS 15
et 26, à condition de la lancer entre l'allumage du Wi-Fi et la connexion ; d'autres qu'elle échoue. En
Ethernet, certains adaptateurs l'acceptent **sans rien changer sur le câble** : l'app afficherait « masqué » à
tort. Le mécanisme d'Apple couvre le Wi-Fi et cache aussi le nom ; c'est lui qu'on vérifie. À reprendre
seulement avec un essai réel, paquets capturés depuis une autre machine.

## Fonctionnement

- Daemon : `crates/pb-daemon/src/identity.rs`. Champs : nom de l'ordinateur, nom local, nom d'hôte (seulement
  s'il est défini), annonces Bonjour (option).
- `state/identity.json` (root, 0600) garde la valeur d'avant de chaque champ, écrite **avant** le changement.
  Un champ dont la remise en place échoue garde son entrée, pour réessayer.
- Un nom modifié à la main depuis est conservé. macOS renomme seul « Mac » en « Mac-2 » ou « Mac (2) » si le
  nom est pris : ces variantes comptent comme neutres.
- Bonjour n'est annoncé coupé que si mDNSResponder a démarré avec la clé : plist lisible par tous, modifié
  (contenu ou droits) avant le démarrage du Mac, et aucun changement noté depuis. Dans le doute : redémarrage
  requis.
- La clé Bonjour ne compte que si c'est un booléen : mDNSResponder ignore une chaîne ou un entier, que
  `defaults read` affiche pourtant « 1 ».
- Limite : `kern.boottime` suit les corrections d'horloge. Si l'horloge est avancée après le démarrage, une clé
  posée hors de Parabellum depuis ce démarrage peut paraître plus ancienne que lui. Les changements faits par
  Parabellum sont notés avec l'identifiant du démarrage, qui ne dépend pas de l'horloge.
- « Aucun câble » seulement si tous les ports filaires ont répondu « inactive ». Un port illisible, sans état
  ou écarté de la liste : « impossible à lire », ou un avertissement si un autre port est actif.
- Le nom d'avant n'est jamais renvoyé par le daemon : le montrer annulerait le masquage.
- Rétablir demande l'administrateur. La désinstallation rétablit les noms avant d'effacer l'état.
- Rien ne touche à SIP, au numéro de série, à l'adresse MAC ni aux réglages réseau.

## Effets de bord à annoncer

- Le nom change aussi dans le Finder des autres Mac, AirDrop, le Bluetooth et la liste d'appareils du compte
  Apple ; `ancien-nom.local` ne répond plus.
- Une box ou un routeur peut garder l'ancien nom en mémoire.
- Bonjour coupé : réception AirDrop et AirPlay, partage de fichiers, d'écran et d'imprimante ne sont plus
  trouvés par les autres appareils. Imprimer et se connecter ailleurs marche toujours.
