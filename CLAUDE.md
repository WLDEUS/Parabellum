# Règles pour les agents qui travaillent dans ce dépôt

Parabellum est un antivirus avec un daemon root qui se met à jour seul : une contamination du dépôt finit
installée en root sur le Mac. Avant de committer :

- Jamais de `git add -A` / `git add .` à l'aveugle : relire `git status` et ajouter les fichiers par nom.
  Aucun binaire, archive, wheel, DMG, échantillon de malware ou fichier téléchargé dans le dépôt.
  `python3 scripts/check_repo_hygiene.py` doit passer.
- Les échantillons de malware ne vivent que dans des dossiers temporaires, ne sont jamais exécutés et ne
  quittent jamais la CI ou une VM isolée.
- Aucun secret (clé minisign, jeton, p12) dans un fichier suivi, un log ou un message de commit.
- Workflows : actions épinglées sur un SHA complet, permissions minimales par job, jamais de clé ni de
  jeton en écriture dans un job qui compile du code tiers ou traite des données hostiles, jamais
  d'expression `${{ … }}` contrôlable dans un `run:` (passer par `env:`). Voir docs/SECURITY-SUPPLY-CHAIN.md.
- Dépendances : `Cargo.lock` et les `*.lock` Python sont la vérité ; toute nouvelle dépendance passe
  `cargo deny check` et `make -C pipeline lock`.
- Ne jamais affaiblir un contrôle (hygiène, cargo-deny, signature, vérification minisign) pour faire
  passer la CI : corriger la cause.
- Nom public de l'auteur : « Deus ». Pas de nom réel dans le dépôt ni dans les commits.
- Interface : pour trouver une vue, un écran, une action ou la commande daemon derrière un bouton, partir de
  `docs/ui-registry.json` (index par mot-clé + liste chaînée `prev`/`next`) ou de
  `python3 scripts/ui_registry.py --find <mot>` plutôt que de relire les sources. Après un changement dans
  `app/`, `make ui-registry` (la CI vérifie que le registre est à jour).

## Vérifier son travail

- Tout : `make lint` (fmt, clippy `-D warnings`, shellcheck) et `make test` (Rust, puis Swift sur macOS).
- Un seul test Rust : `cargo test -p <crate> --lib <chemin::du::test> -- --exact`. Un filtre qui ne trouve
  aucun test réussit quand même : vérifier « 1 passed » dans la sortie.
- Un seul test Swift (macOS) : `cd app && swift test --filter <Classe.test>`.
- Python : `python3 -m pytest -q pipeline/tests ml/tests`.
- Sous Linux, le code macOS est remplacé par des stubs : un test vert n'y prouve rien sur le bac à sable,
  l'app ou `eslogger`. Le dire dans le compte rendu.
- Compte rendu : la commande lancée et sa ligne de résultat, pas seulement « les tests passent ».

## Orchestration

La session principale planifie, délègue et relit ; elle ne fait elle-même que les corrections de quelques
lignes, avec les mêmes vérifications et la même revue de sécurité qu'une tâche déléguée.

- Chaque tâche de `PLAN.md` est confiée à l'agent `task-builder`, une tâche par appel, avec le modèle de
  son champ `Model:`. La session principale lui passe l'identifiant, l'objectif, les fichiers et le done test.
- Une recherche large dans le code (« où / comment est X ? ») passe par l'agent `explorer` ; la session
  principale lit directement un fichier déjà connu.
- Une tâche qui touche la détection, les privilèges, l'extension système ou le filtrage réseau
  (`Security review: oui`) passe par `security-reviewer` avant d'être cochée. Il reçoit seulement le diff
  et la sortie du done test, jamais le raisonnement du builder. Verdict « fix needed » : nouvelle passe
  de `task-builder` avec les constats (ou correction directe si elle tient en quelques lignes), puis
  nouvelle revue.
- Escalade : si `task-builder` échoue deux fois au done test, relancer la tâche avec le modèle `opus`.
- Après chaque tâche réussie (done test relancé par la session principale, revue passée si demandée) :
  cocher la tâche dans `PLAN.md` et committer (fichiers ajoutés par nom, règles ci-dessus).
- `PLAN.md` contient des objectifs, des fichiers et des done tests, jamais de code. Nouvelle tâche :
  `Goal` en une phrase, `Files` en chemins exacts, `Done test` = une commande qui échoue tant que le
  travail n'est pas fait.
- Sessions courtes : une tâche par session ; quand le contexte devient lourd, repartir d'une session
  neuve sur la tâche suivante de `PLAN.md`.
