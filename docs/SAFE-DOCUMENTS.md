# Ouvrir un document suspect

Un PDF piégé attaque le programme qui le lit. Parabellum peut en faire une copie composée seulement d'images
des pages : la copie n'a plus ni script, ni lien, ni police, ni fichier joint. Le principe est celui de
Dangerzone.

## Utilisation

```sh
parabellum document convert facture.pdf
parabellum document convert facture.pdf --output-dir ~/Documents
parabellum --json document convert facture.pdf
```

La copie s'appelle `facture (copie sûre).pdf` (puis `(copie sûre 2)`, etc.), à côté de l'original ou dans le
dossier donné. L'original n'est pas modifié. La commande se lance sans `sudo` et refuse d'être lancée en root ;
le daemon n'intervient pas. Elle n'existe que sur macOS.

En cas d'échec, le code de sortie est 2 et `--json` donne `{"error":{"code","message"}}`. Codes : `as_root`,
`not_found`, `not_regular`, `too_large`, `unsupported`, `protected` (mot de passe), `invalid`, `crashed`,
`timeout`, `memory`, `isolation`, `protocol`, `output`, `unavailable`, `interrupted` (Ctrl-C ou arrêt demandé),
`unwatched` (mémoire du convertisseur impossible à mesurer : arrêt par prudence). Avec `crashed`, `timeout`, `memory` ou
`protocol`, c'est le document qui a fait échouer la conversion : ne pas l'ouvrir.

## Isolation

Deux processus se partagent le travail. Le premier lance le second, vérifie tout ce qu'il envoie et écrit la
copie ; il ne lit pas le document, sauf ses 1024 premiers octets pour y chercher `%PDF-`. Le second lit le
document et n'envoie que des pixels ou un code d'erreur d'un octet. Si son isolation échoue, il s'arrête sans
avoir lu le document.

| Point | Règle pour le processus qui lit le document |
|---|---|
| Fichiers | Reçoit le document déjà ouvert en lecture seule. Lit les dossiers système et les polices de `/Library/Fonts` ; ni le dossier personnel, ni les dossiers temporaires, ni les autres volumes. N'écrit nulle part. |
| Réseau | Interdit, y compris la résolution de noms. |
| Processus | Ne peut ni en créer ni en lancer un autre. |
| Services macOS | Serveur de polices, journal et notifications système seulement. |
| Document | 100 Mo au maximum |
| Pages | 300 converties au maximum (la copie est alors signalée incomplète) |
| Images | 200 points par pouce, 5000 pixels de côté et 12 millions de pixels par page au maximum |
| Durée | 180 s au total, dont 150 s de processeur |
| Mémoire | 1 Gio, vérifiée toutes les 100 ms environ |
| Copie | 500 Mo au maximum ; au-delà, elle s'arrête à la dernière page complète |

Le code est dans `crates/pb-cli/src/document/`. Le test `document_sandbox` vérifie sur macOS que ces accès
sont refusés ; les tests lancés sous Linux ne prouvent rien sur le bac à sable.

## Ce que la copie perd

- La sélection et la recherche de texte, et la lecture par un lecteur d'écran.
- Les liens, les signets, les fichiers joints.
- Les annotations et les champs de formulaire : ils ne sont pas dessinés, donc une valeur saisie peut manquer.
  La commande le signale.
- La signature électronique : la copie ne prouve rien, seul l'original compte.

## Le risque qui reste

- Le document est lu par CoreGraphics, le moteur PDF de macOS. Une faille de ce moteur, combinée à une autre
  qui permet de sortir du bac à sable, atteindrait la session de l'utilisateur. Garder macOS à jour.
- Un convertisseur piraté par le document peut produire une copie au contenu faux. Ne pas décider d'un
  paiement sur la seule foi d'une copie.
- macOS peut avoir déjà lu l'original avant la conversion : Coup d'œil, Spotlight et Mail fabriquent des
  aperçus ou un index.
- Le contenu lui-même peut être un piège : faux RIB, numéro à appeler, adresse à recopier.
- L'original reste dangereux : ne pas l'ouvrir, ou le supprimer.
- Si la commande est interrompue (Ctrl-C, fermeture du terminal), elle arrête le convertisseur et supprime la
  copie inachevée. Si elle est tuée de force (`kill -9`), elle ne peut rien supprimer : une copie inachevée,
  faite seulement d'images, peut rester et doit être supprimée à la main. Le convertisseur, lui, s'arrête seul
  en moins d'une seconde. Seul un convertisseur déjà piraté pourrait continuer : toujours dans son bac à sable,
  mais sans limite garantie de durée ni de mémoire.

## Word

Les documents Word (`.doc`, `.docx`, `.rtf`) ne sont pas pris en charge : ils sont refusés avec une explication.
Demander un PDF à l'expéditeur, ou ne pas ouvrir le fichier. Deux solutions sont possibles.

| | LibreOffice dans la même isolation | Lecteur Word de macOS (`textutil`, `NSAttributedString`) |
|---|---|---|
| Rendu | Fidèle | Mise en page, images et une partie du contenu perdues |
| Installation | Plusieurs centaines de Mo | Rien |
| Surface d'attaque | Grande, avec ses propres mises à jour de sécurité à suivre | Plus petite, mise à jour avec macOS |
| Bac à sable | Plus large : écriture sur disque et processus enfants | Plus large aussi (AppKit), à vérifier sur un Mac |

La seconde est la suite proposée.
