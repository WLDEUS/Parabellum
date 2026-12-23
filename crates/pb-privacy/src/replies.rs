//! Reply letters to an organisation that asks for an identity document or more information, or that
//! refuses (pure). The user reads, edits and sends them; nothing here is sent by the daemon.
//!
//! The organisation's message is hostile input: only the closed enums drawn from it choose between fixed
//! sentences, and the case number (already validated) is repeated in the subject. The model's summary, the
//! message, its sender and the profile's identifiers other than the name never appear.

use crate::agent::classify::{Need, RefusalGround};
use crate::letters::{authority_phrase, clean, format_date, Lang, Letter};
use crate::requests::StoredRequest;
use pb_core::model::{IdentityProfile, RemovalStatus, ReplyKind};

/// The reply that fits the last answer; `None` when there is nothing fixed to say (read it yourself).
pub fn reply(p: &IdentityProfile, r: &StoredRequest, lang: Lang) -> Option<Letter> {
    let date = format_date(r.req.sent_at.unwrap_or(r.req.created_at), lang);
    let paragraphs = match (r.req.status, r.req.last_reply_kind?) {
        (RemovalStatus::NeedsYou, ReplyKind::IdentityRequested) => {
            identity(&r.reply_needs, &date, lang)
        }
        (RemovalStatus::NeedsYou, ReplyKind::InfoRequested) => info(&r.reply_needs, &date, lang),
        (RemovalStatus::Refused, ReplyKind::Refused) => {
            let mut v = refusal(r.reply_ground, &r.reply_needs, &date, lang);
            v.push(last_call(p, lang));
            v
        }
        _ => return None,
    };
    let broker = clean(&r.req.broker_name);
    let name = clean(&p.full_name);
    let text = paragraphs.join("\n\n");
    let (mut subject, body) = match lang {
        Lang::Fr => (
            "Re : demande d'effacement de données personnelles (article 17 du RGPD)".to_string(),
            format!(
                "À l'attention du délégué à la protection des données de {broker},\n\nMadame, Monsieur,\n\n\
{text}\n\nJe vous prie d'agréer, Madame, Monsieur, l'expression de mes salutations distinguées.\n\n{name}\n"
            ),
        ),
        Lang::En => (
            "Re: request for erasure of personal data (Article 17 GDPR)".to_string(),
            format!(
                "To the Data Protection Officer of {broker},\n\nDear Sir or Madam,\n\n{text}\n\n\
Yours faithfully,\n\n{name}\n"
            ),
        ),
    };
    if let Some(t) = &r.reply_ticket {
        subject.push_str(match lang {
            Lang::Fr => " – dossier ",
            Lang::En => " – case ",
        });
        subject.push_str(t);
    }
    Some(Letter { subject, body })
}

/// An identity document is not owed by default: the doubt must be reasonable and explained.
fn identity(needs: &[Need], date: &str, lang: Lang) -> Vec<String> {
    let selfie = needs.contains(&Need::Selfie);
    match lang {
        Lang::Fr => vec![
            format!(
                "Vous me demandez de prouver mon identité avant de donner suite à ma demande du {date}."
            ),
            "L'article 12, paragraphe 6, du RGPD ne vous permet de demander des informations \
supplémentaires que si vous avez des doutes raisonnables quant à mon identité, et l'article 5, \
paragraphe 1, point c), limite cette demande à ce qui est nécessaire. Sauf erreur de ma part, vous ne \
m'avez indiqué aucune raison précise de douter de mon identité."
                .into(),
            format!(
                "Dans ces conditions, exiger une copie d'une pièce d'identité{} me paraît disproportionné \
pour effacer des données : je ne souhaite donc pas vous en transmettre.",
                if selfie {
                    " ou une photo de mon visage"
                } else {
                    ""
                }
            ),
            "Je vous propose une vérification moins intrusive, par exemple l'envoi d'un message de \
confirmation à l'une des coordonnées qui figurent déjà dans ma demande. Si vous estimez que cela ne \
suffit pas, merci de m'expliquer précisément les raisons de vos doutes et pourquoi aucun moyen moins \
intrusif ne convient."
                .into(),
            "En l'absence de doute raisonnable justifié, le délai d'un mois prévu par l'article 12, \
paragraphe 3, du RGPD court à compter de la réception de ma demande initiale."
                .into(),
        ],
        Lang::En => vec![
            format!(
                "You ask me to prove my identity before acting on my request of {date}."
            ),
            "Article 12(6) GDPR allows you to request additional information only where you have \
reasonable doubts concerning my identity, and Article 5(1)(c) limits such a request to what is \
necessary. Unless I am mistaken, you have not given me any specific reason to doubt my identity."
                .into(),
            format!(
                "In these circumstances, requiring a copy of an identity document{} appears \
disproportionate for the erasure of data, and I do not wish to provide one.",
                if selfie {
                    " or a photograph of my face"
                } else {
                    ""
                }
            ),
            "I suggest a less intrusive check, for instance a confirmation message sent to one of the \
contact details already included in my request. If you consider this insufficient, please explain \
precisely the reasons for your doubts and why no less intrusive means is suitable."
                .into(),
            "In the absence of a justified reasonable doubt, the one-month period set by Article 12(3) \
GDPR runs from receipt of my initial request."
                .into(),
        ],
    }
}

fn info(needs: &[Need], date: &str, lang: Lang) -> Vec<String> {
    let mut v = Vec::new();
    let clarify = needs.contains(&Need::Clarification);
    let items: Vec<&str> = needs
        .iter()
        .filter(|n| **n != Need::Clarification)
        .map(|n| need_label(*n, lang))
        .collect();
    if clarify {
        v.push(match lang {
            Lang::Fr => format!(
                "Vous me demandez de préciser ma demande du {date}. Elle porte sur l'effacement de toutes \
les données à caractère personnel me concernant que vous traitez (article 17 du RGPD). Elle vaut aussi \
opposition à leur traitement à des fins de prospection, y compris au profilage lié à cette prospection \
(article 21, paragraphes 2 et 3)."
            ),
            Lang::En => format!(
                "You ask me to clarify my request of {date}. It concerns the erasure of all personal data \
concerning me that you process (Article 17 GDPR). It is also an objection to their processing for direct \
marketing purposes, including related profiling (Article 21(2) and (3))."
            ),
        });
    }
    if !items.is_empty() {
        let list = items.join(", ");
        v.push(match lang {
            Lang::Fr => format!(
                "Avant de donner suite à ma demande du {date}, vous me demandez les éléments suivants : {list}."
            ),
            Lang::En => format!(
                "Before acting on my request of {date}, you ask me for the following: {list}."
            ),
        });
    } else if !clarify {
        v.push(match lang {
            Lang::Fr => format!(
                "Vous me demandez des informations supplémentaires avant de donner suite à ma demande du {date}."
            ),
            Lang::En => {
                format!("You ask me for additional information before acting on my request of {date}.")
            }
        });
    }
    if !items.is_empty() || !clarify {
        v.push(
            match lang {
                Lang::Fr => {
                    "Ma demande contient déjà les informations permettant de me retrouver dans vos \
fichiers : merci d'effectuer la recherche à partir de celles-ci. Si elles ne suffisent vraiment pas, \
merci de m'indiquer quelle donnée précise est strictement nécessaire et pourquoi (article 11, paragraphe \
2, et article 12, paragraphe 6, du RGPD), sans en collecter plus que nécessaire (article 5, paragraphe 1, \
point c)."
                }
                Lang::En => {
                    "My request already contains the information needed to find me in your records: \
please search on that basis. If it is truly insufficient, please tell me which specific item of data is \
strictly necessary and why (Articles 11(2) and 12(6) GDPR), without collecting more than is needed \
(Article 5(1)(c))."
                }
            }
            .into(),
        );
    }
    v.push(
        match lang {
            Lang::Fr => {
                "Je vous remercie de donner suite à ma demande dans le délai prévu par l'article 12, \
paragraphe 3, du RGPD."
            }
            Lang::En => "Please act on my request within the period set by Article 12(3) GDPR.",
        }
        .into(),
    );
    v
}

fn refusal(ground: Option<RefusalGround>, needs: &[Need], date: &str, lang: Lang) -> Vec<String> {
    let mut v = vec![match lang {
        Lang::Fr => format!("Vous refusez de donner suite à ma demande d'effacement du {date}."),
        Lang::En => format!("You refuse to act on my erasure request of {date}."),
    }];
    let text = match (ground, lang) {
        (Some(RefusalGround::IdentityNotProven), _) => {
            // Its own opening sentence already says what the answer was about.
            return identity(needs, date, lang);
        }
        (Some(RefusalGround::LegalObligation), Lang::Fr) => {
            "Vous invoquez une obligation légale de conservation. L'article 17, paragraphe 3, point b), \
du RGPD ne couvre que les données dont un texte précis impose le traitement. Merci de m'indiquer ce \
texte, les catégories de données concernées et leur durée de conservation, d'effacer toutes les autres \
données me concernant et de n'utiliser les données conservées à aucune autre fin."
        }
        (Some(RefusalGround::LegalObligation), Lang::En) => {
            "You rely on a legal obligation to retain data. Article 17(3)(b) GDPR covers only data whose \
processing is required by a specific legal provision. Please tell me which provision applies, which \
categories of data are concerned and how long they are retained, erase all other data concerning me, and \
do not use the retained data for any other purpose."
        }
        (Some(RefusalGround::LegitimateInterest), Lang::Fr) => {
            "Vous invoquez un intérêt légitime. Mon opposition au traitement de mes données à des fins de \
prospection, y compris au profilage lié à cette prospection, est un droit absolu : elle n'a pas à être \
motivée et vous devez cesser ce traitement (article 21, paragraphes 2 et 3, du RGPD). Pour tout autre \
traitement, il vous appartient de démontrer des motifs légitimes et impérieux qui prévalent sur mes \
intérêts, droits et libertés (article 21, paragraphe 1). Merci de me les exposer précisément ou, à \
défaut, d'effacer ces données."
        }
        (Some(RefusalGround::LegitimateInterest), Lang::En) => {
            "You rely on a legitimate interest. My objection to the processing of my data for direct \
marketing purposes, including related profiling, is an absolute right: it requires no justification and \
you must stop that processing (Article 21(2) and (3) GDPR). For any other processing, it is for you to \
demonstrate compelling legitimate grounds which override my interests, rights and freedoms (Article \
21(1)). Please set them out precisely or, failing that, erase the data."
        }
        (Some(RefusalGround::NotConcerned), Lang::Fr) => {
            "Vous estimez ne pas être concerné par ma demande. Le RGPD s'applique aussi à un organisme \
établi hors de l'Union européenne lorsqu'il offre des biens ou des services à des personnes qui s'y \
trouvent ou suit leur comportement au sein de l'Union (article 3, paragraphe 2). Merci de m'indiquer \
précisément pourquoi il ne s'appliquerait pas ou, si vous n'êtes pas le responsable du traitement de mes \
données, qui l'est."
        }
        (Some(RefusalGround::NotConcerned), Lang::En) => {
            "You consider that my request does not concern you. The GDPR also applies to an organisation \
established outside the European Union where it offers goods or services to people who are in the Union \
or monitors their behaviour within the Union (Article 3(2)). Please tell me precisely why it would not \
apply or, if you are not the controller of my data, who is."
        }
        (Some(RefusalGround::Other) | None, Lang::Fr) => {
            "L'article 12, paragraphe 4, du RGPD vous impose de m'informer des motifs de votre refus. \
Merci de m'indiquer précisément la disposition sur laquelle vous vous fondez et les données qu'elle \
concerne, et d'effacer toutes les autres données me concernant."
        }
        (Some(RefusalGround::Other) | None, Lang::En) => {
            "Article 12(4) GDPR requires you to inform me of the reasons for your refusal. Please tell me \
precisely which provision you rely on and which data it concerns, and erase all other data concerning me."
        }
    };
    v.push(text.into());
    v
}

fn last_call(p: &IdentityProfile, lang: Lang) -> String {
    let authority = authority_phrase(p, lang);
    match lang {
        Lang::Fr => format!(
            "Sans réponse satisfaisante de votre part dans un délai de deux semaines, j'introduirai une \
réclamation auprès de {authority}, comme l'article 77 du RGPD m'en donne le droit."
        ),
        Lang::En => format!(
            "Without a satisfactory answer within two weeks, I will lodge a complaint with {authority}, as \
I am entitled to do under Article 77 GDPR."
        ),
    }
}

fn need_label(n: Need, lang: Lang) -> &'static str {
    if lang == Lang::Fr {
        return n.label_fr();
    }
    match n {
        Need::IdDocument => "identity document",
        Need::Selfie => "photograph of my face",
        Need::SignedLetter => "signed letter",
        Need::CustomerId => "customer number",
        Need::AccountEmail => "account email address",
        Need::PostalAddress => "postal address",
        Need::Phone => "phone number",
        Need::BirthDate => "date of birth",
        Need::Clarification => "clarification of the request",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::classify::{GROUNDS, NEEDS};
    use pb_core::model::BrokerInfo;

    const LANGS: [Lang; 2] = [Lang::Fr, Lang::En];

    fn me() -> IdentityProfile {
        IdentityProfile {
            full_name: "Camille Test".into(),
            emails: vec!["q@example.fr".into()],
            phones: vec!["+33 6 12 34 56 78".into()],
            postal_address: "1 rue de la Paix, 75002 Paris".into(),
            birth_date: "1999-01-02".into(),
            ..Default::default()
        }
    }

    fn request(status: RemovalStatus, kind: Option<ReplyKind>) -> StoredRequest {
        let b = BrokerInfo {
            id: "acme".into(),
            name: "Acme".into(),
            email: Some("dpo@acme.example".into()),
            website: None,
            opt_out_url: None,
            region: "eu".into(),
            category: "ads".into(),
            source: "datenanfragen".into(),
            form_origins: Vec::new(),
            form_recipe: None,
        };
        let mut r = crate::requests::plan(&[], &[b], None, 0).remove(0);
        r.req.status = status;
        r.req.sent_at = Some(1_793_491_200);
        r.req.last_reply_kind = kind;
        r.req.last_reply_summary = Some("RESUME-DU-MODELE".into());
        r
    }

    fn check(l: &Letter, lang: Lang, cited: &[&str]) {
        for c in cited {
            assert!(l.body.contains(c), "{c} missing:\n{}", l.body);
        }
        let date = format_date(1_793_491_200, lang);
        assert_eq!(l.body.matches(&date).count(), 1, "{}", l.body);
        assert!(l.body.ends_with("\n\nCamille Test\n"));
        for no in [
            "None",
            "RESUME",
            "q@example.fr",
            "+33",
            "rue de la Paix",
            "1999",
            "  ",
            "\n\n\n",
        ] {
            assert!(!l.body.contains(no), "{no:?} in:\n{}", l.body);
        }
    }

    #[test]
    fn only_requests_and_refusals_get_a_reply() {
        use RemovalStatus as S;
        let kinds = [
            ReplyKind::Erased,
            ReplyKind::NoData,
            ReplyKind::Acknowledged,
            ReplyKind::IdentityRequested,
            ReplyKind::InfoRequested,
            ReplyKind::FormRequired,
            ReplyKind::Refused,
            ReplyKind::AutoReply,
            ReplyKind::Bounce,
            ReplyKind::Other,
        ];
        for status in [
            S::Queued,
            S::DraftReady,
            S::Sent,
            S::Reminded,
            S::Escalated,
            S::Completed,
            S::Refused,
            S::NeedsForm,
            S::NeedsYou,
            S::Failed,
        ] {
            assert!(reply(&me(), &request(status, None), Lang::Fr).is_none());
            for k in kinds {
                let expected = matches!(
                    (status, k),
                    (
                        S::NeedsYou,
                        ReplyKind::IdentityRequested | ReplyKind::InfoRequested
                    ) | (S::Refused, ReplyKind::Refused)
                );
                let got = reply(&me(), &request(status, Some(k)), Lang::Fr).is_some();
                assert_eq!(got, expected, "{status:?} {k:?}");
            }
        }
    }

    #[test]
    fn identity_reply_and_subject() {
        for lang in LANGS {
            let mut r = request(RemovalStatus::NeedsYou, Some(ReplyKind::IdentityRequested));
            let (cited, face): (&[&str], _) = match lang {
                Lang::Fr => (
                    &[
                        "article 12, paragraphe 6",
                        "paragraphe 1, point c)",
                        "article 12, paragraphe 3",
                    ],
                    "photo de mon visage",
                ),
                Lang::En => (
                    &["Article 12(6)", "Article 5(1)(c)", "Article 12(3)"],
                    "photograph of my face",
                ),
            };
            let l = reply(&me(), &r, lang).unwrap();
            check(&l, lang, cited);
            assert!(!l.body.contains(face));
            assert!(l.subject.ends_with(')'), "{}", l.subject);
            r.reply_needs = vec![Need::IdDocument, Need::Selfie];
            r.reply_ticket = Some("REF-81".into());
            let l = reply(&me(), &r, lang).unwrap();
            assert!(l.body.contains(face));
            assert!(l.subject.ends_with(match lang {
                Lang::Fr => "(article 17 du RGPD) – dossier REF-81",
                Lang::En => "(Article 17 GDPR) – case REF-81",
            }));
        }
    }

    #[test]
    fn info_reply_lists_needs_in_fixed_words() {
        for lang in LANGS {
            let mut r = request(RemovalStatus::NeedsYou, Some(ReplyKind::InfoRequested));
            let (minimal, erase_all) = match lang {
                Lang::Fr => ("article 12, paragraphe 6", "article 21, paragraphes 2 et 3"),
                Lang::En => ("Articles 11(2) and 12(6)", "Article 21(2) and (3)"),
            };
            check(&reply(&me(), &r, lang).unwrap(), lang, &[minimal]);
            for (_, n, _) in NEEDS.iter().filter(|(_, n, _)| *n != Need::Clarification) {
                let label = need_label(*n, lang);
                assert!(!label.is_empty());
                r.reply_needs = vec![*n];
                check(&reply(&me(), &r, lang).unwrap(), lang, &[minimal, label]);
            }
            r.reply_needs = vec![Need::Clarification];
            let l = reply(&me(), &r, lang).unwrap();
            check(&l, lang, &[erase_all]);
            assert!(!l.body.contains(minimal));
            r.reply_needs = vec![Need::Clarification, Need::Phone];
            let l = reply(&me(), &r, lang).unwrap();
            for part in [erase_all, minimal, need_label(Need::Phone, lang)] {
                assert!(l.body.contains(part), "{part}");
            }
        }
    }

    #[test]
    fn refusal_reply_for_every_ground() {
        let grounds = GROUNDS.iter().map(|(_, g, _)| Some(*g)).chain([None]);
        for ground in grounds {
            for lang in LANGS {
                let mut r = request(RemovalStatus::Refused, Some(ReplyKind::Refused));
                r.reply_ground = ground;
                let cited = match (ground, lang) {
                    (Some(RefusalGround::LegalObligation), Lang::Fr) => {
                        "article 17, paragraphe 3, point b)"
                    }
                    (Some(RefusalGround::LegalObligation), Lang::En) => "Article 17(3)(b)",
                    (Some(RefusalGround::LegitimateInterest), Lang::Fr) => {
                        "article 21, paragraphes 2 et 3"
                    }
                    (Some(RefusalGround::LegitimateInterest), Lang::En) => "Article 21(2) and (3)",
                    (Some(RefusalGround::NotConcerned), Lang::Fr) => "article 3, paragraphe 2",
                    (Some(RefusalGround::NotConcerned), Lang::En) => "Article 3(2)",
                    (Some(RefusalGround::IdentityNotProven), Lang::Fr) => {
                        "article 12, paragraphe 6"
                    }
                    (Some(RefusalGround::IdentityNotProven), Lang::En) => "Article 12(6)",
                    (Some(RefusalGround::Other) | None, Lang::Fr) => "article 12, paragraphe 4",
                    (Some(RefusalGround::Other) | None, Lang::En) => "Article 12(4)",
                };
                let (right, delay) = match lang {
                    Lang::Fr => ("article 77", "deux semaines"),
                    Lang::En => ("Article 77", "two weeks"),
                };
                let l = reply(&me(), &r, lang).unwrap();
                check(&l, lang, &[cited, right, delay, "CNIL"]);
            }
        }
        let mut abroad = me();
        abroad.country = "BE".into();
        let r = request(RemovalStatus::Refused, Some(ReplyKind::Refused));
        let l = reply(&abroad, &r, Lang::Fr).unwrap();
        assert!(l.body.contains("l'autorité de contrôle compétente"));
    }
}
