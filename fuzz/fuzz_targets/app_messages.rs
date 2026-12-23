//! Requêtes de l'app / du CLI au daemon : découpage en lignes (`read_frame`), analyse (`parse_request`),
//! réencodage et classification des commandes.
//!
//! Entrée : octet 0 = taille maximale d'une ligne (x4), octet 1 = taille des morceaux lus, puis le flux.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_core::config::Config;
use pb_core::ipc::{encode_line, Request, RequestEnvelope};
use pb_daemon::ipc::{parse_request, read_frame, Frame};
use std::sync::OnceLock;
use tokio::io::BufReader;

fn finite(c: &Config) -> bool {
    c.ml.suspicious_threshold.is_finite() && c.intelligence.anomaly_threshold.is_finite()
}

fn check_request(line: &[u8]) {
    let Ok(env) = parse_request(line) else {
        return;
    };
    let _ = env.request.requires_admin();
    let _ = env.request.cli_needs_admin();
    let _ = env.request.is_mutating();
    // Faux positif écarté : un nombre qui déborde de f32 devient infini, que JSON ne sait pas réécrire.
    // `Config::validate` refuse ces valeurs avant tout usage.
    if let Request::SetConfig { config, base } = &env.request {
        if !finite(config) || !base.as_ref().is_none_or(finite) {
            return;
        }
    }
    let out = encode_line::<RequestEnvelope>(&env).expect("requête acceptée non réencodable");
    assert_eq!(out.iter().position(|&b| b == b'\n'), Some(out.len() - 1));
    let again = parse_request(&out[..out.len() - 1]).expect("requête réencodée refusée");
    assert_eq!(again, env);
}

fuzz_target!(|data: &[u8]| {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    let rt = RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("runtime tokio")
    });
    let [max, chunk, stream @ ..] = data else {
        return;
    };
    let max = usize::from(*max) * 4;
    let chunk = usize::from(*chunk % 64) + 1;

    // Les requêtes entières, sans la petite limite de ligne ci-dessous.
    for line in stream.split(|&b| b == b'\n') {
        check_request(line.trim_ascii());
    }

    rt.block_on(async {
        let mut reader = BufReader::with_capacity(chunk, stream);
        let mut buf = Vec::new();
        // Ce que `read_frame` doit rendre : les lignes du flux, jusqu'à la première trop longue.
        let mut expected = stream.split_inclusive(|&b| b == b'\n');
        loop {
            let frame = read_frame(&mut reader, &mut buf, max)
                .await
                .expect("lecture en mémoire");
            assert!(buf.len() <= max);
            let want = expected.next().map(|l| l.strip_suffix(b"\n").unwrap_or(l));
            match frame {
                Frame::Eof => {
                    assert!(want.is_none() && buf.is_empty());
                    break;
                }
                Frame::TooLong => {
                    assert!(buf.is_empty());
                    assert!(want.is_some_and(|l| l.len() > max));
                    break;
                }
                Frame::Line => {
                    assert_eq!(want, Some(buf.as_slice()));
                    check_request(buf.trim_ascii());
                    buf.clear();
                }
            }
        }
    });
});
