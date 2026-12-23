//! Text comparisons on an answer, insensitive to case, punctuation, quote marks and line wrapping: our own
//! letter quoted back is removed before the model reads the answer, and the sentence the model cites is
//! looked up in what is left.

/// A quoted passage of our letter is at least this long (letters and digits, line breaks ignored). Anything
/// shorter is kept: "a copy of an identity document" or "postal address" may well be the organisation's own
/// words, and a demand hidden from the model would be lost.
const MIN_OWN_BLOCK: usize = 60;
/// … and has at least one line this long: a list of short items asked for again is not a quotation.
const MIN_OWN_LINE: usize = 30;
/// Shorter citations prove nothing.
const MIN_QUOTE: usize = 10;

/// Lowercase letters and digits only.
pub(crate) fn norm(s: &str) -> String {
    s.chars()
        .flat_map(char::to_lowercase)
        .filter(|c| c.is_alphanumeric())
        .collect()
}

/// `body` without the passages quoted from one of our `letters` (with or without marks, re-wrapped). A
/// passage is a run of lines that follow each other in the letter too, at least [`MIN_OWN_BLOCK`] long.
pub fn without_own_letter(body: &str, letters: &[String]) -> String {
    let letters: Vec<String> = letters.iter().map(|l| norm(l)).collect();
    let ours = |run: &str| letters.iter().any(|l| l.contains(run));
    let lines: Vec<&str> = body.lines().map(str::trim_end).collect();
    let mut keep = vec![true; lines.len()];
    // Current run: its first line, its text and its longest line.
    let (mut start, mut run, mut longest) = (0, String::new(), 0);
    for i in 0..=lines.len() {
        let n = lines.get(i).map(|l| norm(l));
        if let Some(n) = &n {
            // Blank lines and quote marks alone neither extend nor end a run.
            if n.is_empty() {
                continue;
            }
            let longer = format!("{run}{n}");
            if ours(&longer) {
                if run.is_empty() {
                    (start, longest) = (i, 0);
                }
                longest = longest.max(n.chars().count());
                run = longer;
                continue;
            }
        }
        if longest >= MIN_OWN_LINE && run.chars().count() >= MIN_OWN_BLOCK {
            keep[start..i].fill(false);
        }
        run.clear();
        if let Some(n) = n.filter(|n| ours(n)) {
            (start, longest, run) = (i, n.chars().count(), n);
        }
    }
    let mut out: Vec<&str> = Vec::new();
    for (line, _) in lines.iter().zip(&keep).filter(|(_, k)| **k) {
        let blank = line
            .chars()
            .all(|c| c == '>' || c == '|' || c.is_whitespace());
        if !blank {
            out.push(line);
        } else if out.last().is_some_and(|l| !l.is_empty()) {
            out.push("");
        }
    }
    out.join("\n").trim().to_string()
}

/// `quote` really is in the message (at least [`MIN_QUOTE`] letters or digits).
pub fn quote_is_in(quote: &str, subject_or_body: &str) -> bool {
    let q = norm(quote);
    q.chars().count() >= MIN_QUOTE && norm(subject_or_body).contains(&q)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LETTER: &str =
        "Madame, Monsieur,\n\nJe vous demande d'effacer sans délai l'ensemble des données \
me concernant.\n\nVous devez me confirmer l'effacement dans un délai d'un mois.\n\nCamille Test\n";

    fn fresh(body: &str) -> String {
        without_own_letter(body, &["Another letter".into(), LETTER.into()])
    }

    #[test]
    fn quoted_letter_is_removed_whatever_the_style() {
        let answer = "Bonjour,\nVotre compte est clôturé.";
        // Top-posting, letter pasted as is.
        assert_eq!(fresh(&format!("{answer}\n\n{LETTER}")), answer);
        // "> " marks, nested, and another wrapping.
        let quoted = "> Madame, Monsieur,\n>\n> > Je vous demande d'effacer sans délai\n\
> > l'ensemble des données me concernant.\n>\n| Vous devez me confirmer l’effacement\n| dans un délai d'un mois.";
        assert_eq!(fresh(&format!("{answer}\n\n{quoted}")), answer);
        // HTML converted to text: no marks, re-wrapped, case and spaces changed.
        let html = "MADAME, MONSIEUR,\n   Je vous demande  d'effacer sans\n délai l'ensemble des données me \
concernant. Vous devez me\nconfirmer l'effacement dans un délai d'un mois.";
        assert_eq!(fresh(&format!("{html}\n\n\n\n{answer}")), answer);
        assert_eq!(fresh(LETTER), "");
        assert_eq!(without_own_letter(answer, &[]), answer);
    }

    #[test]
    fn inline_answers_are_kept() {
        let body = "> Je vous demande d'effacer sans délai l'ensemble des données me concernant.\n\
C'est fait.\n\n\n> l'ensemble des données me concernant. Vous devez me confirmer l'effacement\n> dans un délai d'un mois.\n\
Nous ne pouvons pas vous confirmer l'effacement dans un délai d'un mois.";
        assert_eq!(
            fresh(body),
            "C'est fait.\n\nNous ne pouvons pas vous confirmer l'effacement dans un délai d'un mois."
        );
    }

    /// The organisation's own short lines stay, even when our letters contain the same words.
    #[test]
    fn demands_and_reservations_are_kept() {
        let ours = "Merci d'effacer mes données. Exiger une copie d'une pièce d'identité me paraît \
disproportionné. Requiring a copy of an identity document appears disproportionate.\n- Adresse postale : 1 rue X\n\
- Date de naissance : 1999-01-02\nVous me demandez : identifiant client, e-mail du compte, adresse postale, \
numéro de téléphone, date de naissance.\n"
            .to_string();
        for body in [
            "Merci de nous transmettre :\n- une copie d'une pièce d'identité",
            "Please send us:\n- a copy of an identity document",
            "Vos données ont été supprimées, sauf :\n- adresse postale\n- date de naissance",
            "Il manque :\n- identifiant client\n- e-mail du compte\n- adresse postale\n- numéro de téléphone\n- date de naissance",
            "Il nous manque :\n> une copie d'une pièce d'identité\n> Adresse postale",
        ] {
            assert_eq!(without_own_letter(body, std::slice::from_ref(&ours)), body);
        }
    }

    #[test]
    fn citations() {
        let body = "Bonjour,\nVos données ont\nété supprimées !";
        assert!(quote_is_in("« vos données ont été supprimées. »", body));
        assert!(!quote_is_in("Vos données seront supprimées", body));
        assert!(!quote_is_in("Bonjour", body));
        assert!(!quote_is_in("", body));
    }
}
