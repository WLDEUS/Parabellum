# Fuzzing

Cibles [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) qui envoient des entrées hostiles aux
parseurs : `app_messages`, `worker_messages`, `update_archive`, `update_manifest`, `mail`,
`vpn_profile`. `planted_crash` est la cible témoin : elle doit échouer.

```sh
rustup toolchain install nightly-2026-12-15
cargo install --locked cargo-fuzz --version 0.13.2
mkdir -p fuzz/corpus/mail
cargo +nightly-2026-12-15 fuzz run mail fuzz/corpus/mail fuzz/seeds/mail -- -max_total_time=60
```

Une entrée fautive est écrite dans `fuzz/artifacts/<cible>/` ; la rejouer avec
`cargo +nightly-2026-12-15 fuzz run <cible> <fichier>`.

Le dépôt est public : une entrée qui révèle une faille ne se committe pas (ni comme graine, ni dans un
commentaire) avant correction. Les journaux et artefacts GitHub Actions d'un dépôt public sont lisibles
par toute personne connectée à GitHub : traiter un run rouge comme une divulgation et corriger vite.

`fuzz/Cargo.lock` part d'une copie du `Cargo.lock` racine. Après une mise à jour des dépendances :
`cp Cargo.lock fuzz/Cargo.lock`, `cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 >/dev/null`,
puis `python3 fuzz/check_lock.py --strict`.

Ces cibles tournent sous Linux : le code propre à macOS n'y est pas exercé.
