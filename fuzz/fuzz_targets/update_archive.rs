//! Extraction de l'archive de la base de menaces.
//!
//! Selon le premier octet (modulo 4) : 0 = le reste est un tar brut, compressé ici (sinon le CRC gzip
//! arrêterait le fuzzer) ; 1 = le reste est passé tel quel comme gzip ; sinon une archive aux en-têtes
//! valides est construite, une entrée par ligne : `<type tar><nom>:<contenu>`.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

pub(crate) use pb_updater::UpdateError;

// L'extracteur n'est pas public : le fichier est compilé tel quel dans ce crate, plutôt que de changer sa
// visibilité. Renommer ou déplacer unpack.rs ou fsutil.rs casse ce build, c'est accepté.
#[allow(dead_code)]
#[path = "../../crates/pb-updater/src/fsutil.rs"]
mod fsutil;
#[allow(dead_code)]
#[path = "../../crates/pb-updater/src/unpack.rs"]
mod unpack;

const ALLOWED: &[&str] = &[
    "a",
    "dns/ads.txt",
    "hashes/malware.sha256",
    "yara/x/rules.yar",
];

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gz.write_all(data).expect("gzip en mémoire");
    gz.finish().expect("gzip en mémoire")
}

fn build_tar(spec: &[u8]) -> Vec<u8> {
    let mut tar = Vec::new();
    for line in spec.split(|&b| b == b'\n').take(80) {
        let Some((&kind, rest)) = line.split_first() else {
            continue;
        };
        let colon = rest.iter().position(|&b| b == b':').unwrap_or(rest.len());
        let name = &rest[..colon];
        let content = rest.get(colon + 1..).unwrap_or(b"");
        let mut header = tar::Header::new_gnu();
        // Écrit directement : `set_path` refuserait justement les noms à tester.
        let field = &mut header.as_old_mut().name;
        let n = name.len().min(field.len());
        field[..n].copy_from_slice(&name[..n]);
        header.set_entry_type(tar::EntryType::new(kind));
        header.set_size(content.len() as u64);
        header.set_mode(0o777);
        header.set_cksum();
        tar.extend_from_slice(header.as_bytes());
        tar.extend_from_slice(content);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }
    tar.resize(tar.len() + 1024, 0);
    tar
}

/// Tout ce qui est sous `dir` doit être un dossier ou un fichier régulier ; rend les fichiers hachés.
fn walk(root: &Path, dir: &Path, files: &mut BTreeMap<String, String>) {
    for entry in std::fs::read_dir(dir).expect("lecture de dest") {
        let path = entry.expect("lecture de dest").path();
        let meta = std::fs::symlink_metadata(&path).expect("métadonnées");
        if meta.is_dir() {
            walk(root, &path, files);
        } else {
            assert!(meta.is_file(), "ni dossier ni fichier régulier : {path:?}");
            let rel = path.strip_prefix(root).expect("sous dest");
            let rel = rel.to_str().expect("nom UTF-8").to_string();
            let data = std::fs::read(&path).expect("lecture d'un fichier extrait");
            files.insert(rel, hex::encode(Sha256::digest(data)));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let gz = match mode % 4 {
        0 => gzip(rest),
        1 => rest.to_vec(),
        _ => gzip(&build_tar(rest)),
    };

    let shm = Path::new("/dev/shm");
    let parent = if shm.is_dir() {
        tempfile::tempdir_in(shm)
    } else {
        tempfile::tempdir()
    }
    .expect("dossier temporaire");
    let archive = parent.path().join("bundle.tar.gz");
    let dest = parent.path().join("dest");
    std::fs::write(&archive, gz).expect("écriture de l'archive");

    let allowed: BTreeSet<String> = ALLOWED.iter().map(|s| s.to_string()).collect();
    let limits = unpack::UnpackLimits {
        max_entries: 64,
        max_file_bytes: 1 << 20,
        max_total_bytes: 2 << 20,
    };
    let result = unpack::unpack_bundle(&archive, &dest, &allowed, limits);

    for entry in std::fs::read_dir(parent.path()).expect("lecture du parent") {
        let name = entry.expect("lecture du parent").file_name();
        assert!(
            name == "bundle.tar.gz" || name == "dest",
            "écriture hors de dest : {name:?}"
        );
    }
    if let Ok(digests) = result {
        let mut files = BTreeMap::new();
        walk(&dest, &dest, &mut files);
        for name in files.keys() {
            assert!(
                allowed.contains(name) || name == pb_core::db::MANIFEST_FILE,
                "fichier non permis : {name}"
            );
        }
        assert_eq!(files, digests);
    }
});
