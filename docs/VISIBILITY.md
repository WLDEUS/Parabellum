# Score de visibilité en ligne

Ce qu'on peut trouver sur toi en ligne, d'après ce que Parabellum sait déjà, et par quoi commencer.
L'écran montre d'abord une courte liste de choses à faire, la plus grave en premier, puis le score.

## Règles

1. **Aucun nouvel envoi.** Le calcul ne lit que l'état déjà enregistré par le service : recherche de fuites que tu
   as activée, demandes RGPD, liste signée des courtiers. Ouvrir l'écran n'interroge aucun service.
2. **Inconnu n'est jamais bon.** Ce qui n'a pas été vérifié élargit la fourchette vers le haut, il ne la baisse pas.
3. **Un bon score n'est pas une preuve.** Ne jamais écrire « anonyme », « invisible » ou « rien sur toi » :
   Parabellum ne voit ni les réseaux sociaux, ni les moteurs de recherche, ni les fuites non publiées.
4. Chaque point dit d'où il vient.

## Score : une fourchette de 0 à 100

Plus c'est haut, plus tu es exposé. `low` ne compte que ce qui est constaté ; `high` suppose que tout ce qui est
inconnu est mauvais. Les deux sont la somme des trois domaines, arrondie une seule fois, à la fin (`low` vers
le bas, `high` vers le haut). L'écran affiche « 35 à 80 sur 100 », ou une seule valeur si elles sont égales.
Sans aucun domaine vérifié, même en partie, il n'y a pas de score (`low` et `high` absents) : « pas encore mesurable ».

| Domaine | Points | Constaté (`low`) | Inconnu (ajouté à `high`) |
|---|---|---|---|
| Fuites de données (`leaks`) | 50 | par fuite non traitée : mot de passe 15, sinon donnée durable 10, sinon 2 ; plafond 50 | voir « Adresses » ; une fuite non traitée au contenu inconnu garde ses points dans `low` et compte 15 dans `high` |
| Comptes exposés (`accounts`) | 15 | 3 par site distinct non traité ; plafond 15 | voir « Adresses » |
| Courtiers en données (`brokers`) | 35 | part des organismes dont la demande est refusée, en retard ou à porter en plainte | part des organismes jamais contactés, en attente, ou en échec d'envoi |

**Donnée durable** : ce qui ne se change pas comme un mot de passe (téléphone, adresse postale, date de naissance,
pièce d'identité, données bancaires ou de santé, position ; pas l'adresse IP). Une fuite traitée qui en contient garde
3 points dans `leaks` : fermer le compte n'efface pas la copie qui circule. Une fuite traitée au contenu
inconnu compte 0 dans `low` et 3 dans `high`. Une autre fuite traitée compte 0.

**Adresses** : l'ensemble A réunit les adresses surveillées (`breach.emails`) et celles de l'identité RGPD,
sans doublon ni casse. Une adresse est vérifiée si le service choisi aujourd'hui a répondu pour elle il y a moins de 30 jours, ou de
deux intervalles de vérification si c'est plus long. Une date dans le futur ne compte pas. Avec U adresses non
vérifiées, `high` ajoute (plafond − constaté haut) × U / A. A vide : domaine inconnu, tout le plafond va dans `high`.
Les fuites déjà trouvées pour une adresse comptent même si l'adresse n'est plus vérifiée, sauf si elle est sortie de A.

**Courtiers** : N est le nombre d'organismes des régions choisies plus ceux qui ont une demande sans être dans la
liste. On garde la demande la plus récente de chacun. Un effacement confirmé compte 0 pendant `repeat_every_days`
(180 jours si ce réglage est à 0), puis redevient inconnu : les courtiers recollectent. Liste absente et aucune
demande : domaine inconnu. Liste illisible : on ne sait pas combien d'organismes manquent, donc `high` vaut 35 et
l'état est au mieux `partial` ; `low` ne porte que sur les organismes qui ont une demande, au risque d'être trop haut,
jamais trop bas. Une relance n'efface pas le délai dépassé : l'organisme compte toujours, seule l'action
attend.

**État d'un domaine** : `unknown` (rien de vérifié), `partial` (une partie inconnue), `known` (tout vérifié).

**Même fuite, deux services** : XposedOrNot et Have I Been Pwned nomment parfois un site autrement. Pour compter les
sites, les noms sont comparés en minuscules, lettres et chiffres seulement.

**Contenu inconnu** : le service ne dit pas ce qui a fuité, ou cite une donnée que Parabellum ne sait pas classer.
Une réponse inattendue du service est une erreur, jamais « aucune fuite », et une fuite annoncée sans nom est gardée
(plusieurs fuites sans nom pour une même adresse comptent pour une seule).

## À faire, dans cet ordre

Une seule ligne par type, absente si elle ne compte aucun élément, avec le nombre et au plus 10 noms. L'ordre est fixe
et ne dépend pas du nombre.

| Type | Gravité | Quand |
|---|---|---|
| `change_passwords` | haute | fuites non traitées avec mot de passe |
| `watch_lasting_data` | haute | autres fuites non traitées avec donnée durable |
| `complain` | moyenne | demandes en retard ou à porter en plainte |
| `answer_brokers` | moyenne | demandes `needs_you`, `needs_form` ou `refused` |
| `send_requests` | moyenne | brouillons à envoyer ou envois en échec |
| `add_address` | moyenne | A est vide |
| `check_addresses` | moyenne | adresses de A non vérifiées (compte seul, jamais les adresses) |
| `contact_brokers` | moyenne | organismes sans demande, ou effacement trop ancien |
| `review_accounts` | basse | autres fuites non traitées : ancien compte à fermer |

## Fuites traitées

Une fuite publique ne disparaît jamais : sans action de ta part le score ne pourrait pas baisser. « C'est réglé »
(mot de passe changé partout, ou compte fermé) enregistre une date sur la fuite ; c'est réversible, et l'app ne peut pas
le vérifier, elle le dit. Si le service révèle plus tard qu'un mot de passe ou une donnée durable avait fuité
aussi, la marque est retirée.

## Accès

Le rapport révèle les sites où tu as un compte : réservé à l'app installée, comme la liste des fuites. La CLI seule
demande l'accord administrateur, pour lire comme pour marquer une fuite. L'état reste dans `state/privacy/` (root).
