//! `parabellum document convert <file>` (local, as the user). With `--json`, success prints
//! [`Converted`] and failure prints `{"error": {"code", "message"}}` on stdout with exit code 2.

use super::signals::Interrupts;
use super::supervisor::{self, Converted, Limits};
use super::DocumentError;
use crate::cli::Cli;
use crate::commands::{CliError, Output, EXIT_ERROR, EXIT_OK};
use crate::format::bytes;
use clap::{Args, Subcommand};
use std::path::PathBuf;

#[derive(Debug, Args)]
pub struct DocumentArgs {
    #[command(subcommand)]
    pub action: DocumentCmd,
}

#[derive(Debug, Subcommand)]
pub enum DocumentCmd {
    /// Convertir un PDF suspect en un nouveau PDF composé seulement d'images. L'original n'est lu que
    /// par un processus isolé (ni réseau, ni accès aux fichiers) et n'est pas modifié.
    Convert {
        /// PDF à convertir.
        #[arg(value_name = "FICHIER")]
        file: PathBuf,
        /// Dossier de la copie (défaut : à côté de l'original).
        #[arg(long, value_name = "DOSSIER")]
        output_dir: Option<PathBuf>,
    },
}

/// Text safe to print: no terminal escape and no bidirectional override from a file name.
pub(super) fn printable(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect()
}

fn human(c: &Converted) -> String {
    let mut o = format!(
        "Copie en images créée : {} ({} page(s), {})\n",
        printable(&c.output),
        c.pages,
        bytes(c.size_bytes)
    );
    if c.truncated {
        o.push_str(&format!(
            "Attention : copie incomplète, {} page(s) sur {}.\n",
            c.pages, c.pages_total
        ));
    }
    if c.annotations_skipped {
        o.push_str(
            "Attention : des annotations ou des champs de formulaire ne figurent pas dans la copie.\n",
        );
    }
    o.push_str(
        "Ouvrez la copie, pas l'original. Le risque baisse sans disparaître : le contenu affiché peut \
         rester trompeur.\n",
    );
    o
}

pub fn run(cli: &Cli, io: &mut Output<'_>, args: &DocumentArgs) -> Result<i32, CliError> {
    let DocumentCmd::Convert { file, output_dir } = &args.action;
    let result = if io.is_root {
        Err(DocumentError::AsRoot)
    } else if cfg!(not(target_os = "macos")) {
        Err(DocumentError::Unavailable)
    } else {
        // Ctrl-C ends the conversion cleanly: worker killed, unfinished copy removed.
        Interrupts::catch()
            .map_err(|_| DocumentError::Isolation)
            .and_then(|_interrupts| {
                let worker = supervisor::worker_command()?;
                supervisor::convert(file, output_dir.as_deref(), worker, &Limits::default())
            })
    };
    match result {
        Ok(c) => {
            if cli.json {
                let s = serde_json::to_string(&c).map_err(|e| CliError::Usage(e.to_string()))?;
                writeln!(io.out, "{s}")?;
            } else {
                write!(io.out, "{}", human(&c))?;
            }
            Ok(EXIT_OK)
        }
        Err(e) => {
            if cli.json {
                let body = serde_json::json!({
                    "error": { "code": e.code(), "message": e.to_string() }
                });
                writeln!(io.out, "{body}")?;
            } else {
                writeln!(io.err, "parabellum : {e}")?;
            }
            Ok(EXIT_ERROR)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_run(args: &[&str], is_root: bool) -> (i32, String, String) {
        let cli = Cli::try_parse_args([&["parabellum"], args].concat()).unwrap();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = crate::run(
            &cli,
            &mut Output {
                out: &mut out,
                err: &mut err,
                progress: false,
                is_root,
            },
        );
        let text = |v| String::from_utf8(v).unwrap();
        (code, text(out), text(err))
    }

    #[test]
    fn root_is_refused_before_anything_is_read() {
        let (code, out, _) = cli_run(&["--json", "document", "convert", "/nonexistent.pdf"], true);
        assert_eq!(code, EXIT_ERROR);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["error"]["code"], "as_root");
        let (code, out, err) = cli_run(&["document", "convert", "/nonexistent.pdf"], true);
        assert_eq!((code, out.as_str()), (EXIT_ERROR, ""));
        assert!(err.contains("sans sudo"), "{err}");
    }

    #[test]
    fn missing_file_is_a_json_error() {
        let (code, out, _) = cli_run(
            &["--json", "document", "convert", "/nonexistent.pdf"],
            false,
        );
        assert_eq!(code, EXIT_ERROR);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let expected = if cfg!(target_os = "macos") {
            "not_found"
        } else {
            "unavailable"
        };
        assert_eq!(v["error"]["code"], expected, "{out}");
    }

    #[test]
    fn success_json_and_text() {
        let c = Converted {
            source: "/a/x.pdf".into(),
            output: "/a/x\u{1b}[2J (copie sûre).pdf".into(),
            pages: 300,
            pages_total: 512,
            truncated: true,
            annotations_skipped: true,
            size_bytes: 123,
        };
        assert_eq!(
            serde_json::to_value(&c).unwrap(),
            serde_json::json!({
                "source": "/a/x.pdf", "output": "/a/x\u{1b}[2J (copie sûre).pdf", "pages": 300,
                "pages_total": 512, "truncated": true, "annotations_skipped": true, "size_bytes": 123
            })
        );
        let h = human(&c);
        assert!(h.contains("300 page(s) sur 512"), "{h}");
        assert!(h.contains("annotations"), "{h}");
        assert!(!h.contains('\u{1b}'), "{h}");
    }
}
