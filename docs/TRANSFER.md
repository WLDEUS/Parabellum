# Transfert de fichiers chiffré par lien

But : envoyer des fichiers à quelqu'un en lui donnant un lien, sans compte, sans serveur de Parabellum et sans
révéler l'adresse IP de l'un à l'autre. Tout tourne dans la CLI `parabellum`, avec les droits de l'utilisateur ;
le daemon root n'intervient jamais.

## Les deux modes

| | Direct (par défaut) | Dépôt |
|---|---|---|
| Où est le fichier chiffré | sur le Mac de l'expéditeur, le temps du transfert | là où l'expéditeur le pose (release GitHub, clé USB, cloud…) |
| Les deux personnes en ligne en même temps | oui | non |
| Compte nécessaire | aucun | celui de l'hébergeur choisi |
| L'autre personne voit | une adresse `.onion` jetable | l'adresse du dépôt |
| Un tiers peut voir | qu'un Mac utilise Tor (son fournisseur d'accès) | voir « Pourquoi GitHub n'est pas le mode par défaut » |

**Direct** : le Mac de l'expéditeur ouvre un service onion Tor (bibliothèque Arti, du Tor Project). Son adresse est
créée pour ce transfert, gardée en mémoire seulement, et disparaît après la livraison ou le délai choisi. Les
connexions passent par des relais Tor des deux côtés : aucun des deux ne voit l'adresse IP de l'autre.

**Dépôt** : Parabellum écrit un fichier `transfert-xxxxxxxx.age`. L'expéditeur le met en ligne lui-même, colle son
adresse HTTPS et obtient le lien. Le destinataire le télécharge par Tor, ou ouvre un fichier reçu autrement.
L'hébergeur voit alors l'heure du téléchargement et une adresse de sortie Tor, pas celle du destinataire ; le relais de
sortie voit le nom du site, pas le fichier. La façon dont Parabellum ouvre la connexion TLS est reconnaissable : un
hébergeur peut deviner que plusieurs téléchargements viennent de Parabellum, sans savoir de qui.

## Pourquoi GitHub n'est pas le mode par défaut

- **Anonymat** : il faut un compte avec un email valide ; le dépôt, la release et leur date sont publics et liés à ce
  compte. GitHub voit l'adresse IP de l'expéditeur, sauf s'il passe lui-même par Tor ou un VPN.
- **Durée** : un fichier public peut être copié par n'importe qui avant d'être supprimé, et rester chez lui.
- **Limites** (docs.github.com, décembre 2026) : 100 Mio par fichier dans un dépôt, moins de 2 Gio par fichier de
  release. Les conditions d'utilisation permettent de brider l'hébergement ou de suspendre un compte en cas d'usage
  excessif de bande passante, et n'autorisent qu'un compte gratuit par personne.
- Il reste utile quand les deux personnes ne sont pas en ligne ensemble. Préférer un **fichier de release** à un
  commit : il se supprime, alors qu'un commit reste dans l'historique et dans ses copies.

Parabellum ne demande donc aucun jeton GitHub : la mise en ligne reste un geste de l'utilisateur.

## Chiffrement

- Format [age](https://age-encryption.org/v1), par la crate `age` ; rien de maison. Une clé hybride post-quantique
  (ML-KEM-768 + X25519) est créée pour chaque transfert. Le fichier s'ouvre aussi sans Parabellum, avec un outil
  `age` qui connaît ce type de clé (vérifié avec `age` 1.4 en Go) : `age -d -i cle.txt transfert.age`, un second `age -d`
  s'il y a un mot de passe, puis `tar -x`. Cette voie n'applique ni la quarantaine ni les contrôles ci-dessous.
- Un mot de passe facultatif ajoute une couche age (scrypt) à l'intérieur : à donner par un autre canal, il protège
  si le lien est intercepté.
- Contenu regroupé en tar : noms de fichiers chiffrés, ni nom d'utilisateur, ni dates, ni attributs du Mac. La
  taille est arrondie (Padmé) pour ne pas trahir la taille exacte.

La crate `age` se dit elle-même en bêta avant sa version 1.0 ; le format, lui, est stable et a une implémentation de
référence indépendante en Go.

## Le lien

`parabellum://receive#v=1&o=<adresse onion>&k=<clé>` ou `…#v=1&u=<adresse https>&k=<clé>` (ou sans `o` ni `u` quand le
fichier est remis à la main). **Qui a le lien a le fichier** : l'envoyer par une messagerie chiffrée. Il n'est jamais
passé en argument de commande (visible des autres programmes), seulement sur l'entrée standard.

## À la réception

- Rien n'est téléchargé avant l'accord explicite : un lien peut être ouvert par n'importe quelle page web.
- Connexion par Tor seulement, jamais en direct en cas d'échec.
- Déchiffrement et extraction dans un dossier neuf et privé, renommé seulement quand tout a été vérifié. Seuls les
  fichiers ordinaires et les dossiers sont acceptés : ni lien symbolique, ni chemin `..`, ni bit exécutable.
- Les fichiers reçus portent la quarantaine de macOS, comme un téléchargement de navigateur : Gatekeeper les contrôle.
- Parabellum demande au daemon d'analyser le dossier reçu dès qu'il est en place ; si le service ne répond pas,
  l'app et la commande disent « non analysé ».
- Le chiffrement ne dit pas qui a envoyé le fichier.

## Limites

- Le fournisseur d'accès voit que Tor est utilisé. Les ponts (pays où Tor est bloqué) ne sont pas encore gérés.
- Le dossier `~/Library/Application Support/Parabellum/Tor` garde les relais d'entrée et l'annuaire de Tor (en changer à
  chaque transfert nuirait à l'anonymat). Il ne contient ni adresse, ni clé, ni nom de fichier, mais ses dates montrent
  à qui examine le Mac qu'un transfert a eu lieu. Après un arrêt brutal, les points d'introduction du dernier envoi y
  restent aussi jusqu'au transfert suivant. `parabellum transfer forget` efface ce dossier (fichiers supprimés, pas
  réécrits) ; le transfert suivant démarre alors plus lentement.
- Le Mac de l'expéditeur doit rester allumé et connecté pendant un transfert direct.
- L'anonymat du réseau ne retire pas ce que contient le fichier : nom de l'auteur, position d'une photo… L'option de
  nettoyage couvre JPEG, PNG, WebP et documents Office récents (docx, xlsx, pptx…), en mémoire : aucune copie en clair
  n'est écrite sur le disque. Dans un document Office, elle retire auteur, dates, société, propriétés personnalisées et
  vignette, et nettoie les images JPEG, PNG et WebP incluses.
- Un document n'est annoncé « nettoyé » que si aucune partie douteuse ne reste. Commentaires, suivi des modifications,
  objets incorporés, macros, données XML personnalisées, chemins de dossiers, modèle ou fichier externe lié, autres
  formats d'image ou document anormalement volumineux le classent
  parmi les fichiers **non nettoyés**, comme les PDF, les vidéos et tout autre format (`exiftool` n'est pas utilisé pour
  les transferts) : ces fichiers partent quand même, à vérifier avant de donner le lien.
- Le nettoyage ne touche pas ce qui fait partie du document : texte, titre, texte de remplacement des images, noms des
  fichiers, ni les identifiants de révision internes de Word et les profils de couleur des images.
- Si la recherche VirusTotal (désactivée par défaut) est activée, l'empreinte d'un fichier reçu jugé suspect part sans
  passer par Tor. Le service garde aussi dans son historique le chemin des dossiers analysés, que `parabellum transfer
  forget` n'efface pas.
