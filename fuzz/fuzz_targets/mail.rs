//! Messages reçus par l'agent mail et réponse du modèle qui les classe.
#![no_main]

use libfuzzer_sys::fuzz_target;
use pb_privacy::agent::classify::{
    base_domain, parse_output, same_site, sanitize_summary, ClassifyInput,
};
use pb_privacy::agent::parse::{parse_for, MAX_BODY_CHARS};
use pb_privacy::forms::origin_of;

/// Boîtes dont les règles d'authentification diffèrent ; la taille de l'entrée choisit la boîte.
const IMAP_HOSTS: &[&str] = &["imap.free.fr", "imap.gmail.com", "imap.mail.me.com"];
const BROKER_DOMAIN: &str = "privacy.acme.example";

fn check_summary(s: &str) {
    assert!(s.chars().count() <= 200);
    assert!(!s
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | '`' | '[' | ']' | '|')));
    assert!(!s.starts_with(' ') && !s.contains("  "));
}

fn check_domains(host: &str, domain: &str) {
    let base = base_domain(domain);
    assert_eq!(base_domain(&base), base);
    assert!(!base.bytes().any(|b| b.is_ascii_uppercase()));
    if same_site(host, domain) {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        assert!(!base.is_empty());
        assert!(host == base || host.ends_with(&format!(".{base}")));
    }
}

fn check_classification(raw: &str, body: &str) {
    let input = ClassifyInput {
        broker_name: "Acme",
        broker_domain: BROKER_DOMAIN,
        subject: "Re: demande",
        body,
    };
    let Ok(c) = parse_output(raw, &input) else {
        return;
    };
    check_summary(&c.summary);
    if let Some(u) = c.form_url {
        // L'URL rendue est réécrite par l'analyseur d'URL : elle n'est pas forcément telle quelle dans le corps.
        assert!(u.len() <= 500);
        let origin = origin_of(&u).expect("URL acceptée sans origine https");
        let host = origin.strip_prefix("https://").expect("https");
        assert!(!host.contains(':'), "port accepté");
        assert!(same_site(host, BROKER_DOMAIN), "hors du site : {origin}");
    }
}

fuzz_target!(|data: &[u8]| {
    let host = IMAP_HOSTS[data.len() % IMAP_HOSTS.len()];
    if let Some(m) = parse_for(1, data, host, None, &["me@free.fr"]) {
        // Sans verdict du fournisseur, l'expéditeur n'est jamais authentifié.
        assert!(!m.unverified || m.auth_failed);
        assert!(m.body.chars().count() <= MAX_BODY_CHARS);
        assert!(m.subject.chars().count() <= 300);
        assert!(!m.body.chars().any(|c| c.is_control() && c != '\n'));
        assert!(!m.subject.chars().any(char::is_control));
        check_domains(&m.from_domain, BROKER_DOMAIN);
    }
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    check_summary(&sanitize_summary(text));
    let (first, rest) = text.split_once('\n').unwrap_or((text, ""));
    check_domains(first, rest);
    // Première ligne : la réponse du modèle ; le reste : le corps du message.
    check_classification(first, rest);
});
