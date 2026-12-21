import Foundation

/// Why a page was not filled or not sent (found by `FormPage.script`).
public enum FormPageProblem: Equatable, Sendable {
    case fieldMissing(String)
    case fieldAmbiguous(String)
    case fieldUnsupported(String)
    case fieldHidden(String)
    case notOneForm
    case actionOffsite(String)
    case opensElsewhere
    case passwordOrFile
    case payment
    case requiredNotPlanned(String)
    case optionMissing(String)
    case valueChanged(String)
    case invalid(String)
    case noSubmit
    case alreadyConfirmed
    case captcha
    /// The form is incomplete and content from this other site was blocked.
    case blocked(String)
    case unexpected(String)

    /// From the script's answer; nil when the page passed.
    public init?(_ answer: Any?) {
        guard let dict = answer as? [String: Any] else {
            self = .unexpected("no answer")
            return
        }
        if dict["ok"] as? Bool == true { return nil }
        let detail = String((dict["detail"] as? String ?? "").prefix(120))
        switch dict["code"] as? String ?? "" {
        case "field_missing": self = .fieldMissing(detail)
        case "field_ambiguous": self = .fieldAmbiguous(detail)
        case "field_unsupported": self = .fieldUnsupported(detail)
        case "field_hidden": self = .fieldHidden(detail)
        case "not_one_form": self = .notOneForm
        case "action_offsite": self = .actionOffsite(detail)
        case "opens_elsewhere": self = .opensElsewhere
        case "password_or_file": self = .passwordOrFile
        case "payment": self = .payment
        case "required_not_planned": self = .requiredNotPlanned(detail)
        case "option_missing": self = .optionMissing(detail)
        case "value_changed": self = .valueChanged(detail)
        case "invalid": self = .invalid(detail)
        case "no_submit": self = .noSubmit
        case "already_confirmed": self = .alreadyConfirmed
        case "captcha": self = .captcha
        case "blocked": self = .blocked(detail)
        default: self = .unexpected(detail)
        }
    }

    public var message: String {
        switch self {
        case let .fieldMissing(s): return String(localized: "champ introuvable : \(s)")
        case let .fieldAmbiguous(s): return String(localized: "plusieurs champs correspondent à \(s)")
        case let .fieldUnsupported(s): return String(localized: "type de champ inattendu : \(s)")
        case let .fieldHidden(s): return String(localized: "champ caché sur la page : \(s)")
        case .notOneForm: return String(localized: "les champs ne sont pas dans un seul formulaire")
        case let .actionOffsite(s): return String(localized: "le formulaire s'envoie vers une adresse non vérifiée : \(s)")
        case .opensElsewhere: return String(localized: "le formulaire s'ouvre dans une autre fenêtre")
        case .passwordOrFile: return String(localized: "la page demande un mot de passe ou un fichier")
        case .payment: return String(localized: "la page demande des données de paiement")
        case let .requiredNotPlanned(s): return String(localized: "champ obligatoire non prévu : \(s)")
        case let .optionMissing(s): return String(localized: "choix introuvable : \(s)")
        case let .valueChanged(s): return String(localized: "la page a modifié la valeur de \(s)")
        case let .invalid(s): return String(localized: "la page refuse la valeur de \(s)")
        case .noSubmit: return String(localized: "bouton d'envoi introuvable")
        case .alreadyConfirmed: return String(localized: "la confirmation s'affiche déjà avant l'envoi")
        case .captcha: return String(localized: "le formulaire demande un CAPTCHA : à remplir dans le navigateur")
        case let .blocked(s): return String(localized: "le formulaire a besoin d'un autre site, bloqué : \(s)")
        case let .unexpected(s): return String(localized: "page inattendue : \(s)")
        }
    }
}

/// JavaScript run in the form's page, in an isolated content world: the page can change its DOM but not the
/// functions used here. Every DOM property is read through its prototype, because a form whose input is
/// named `action` or `elements` hides the real property.
public enum FormPage {
    /// `check`: only check the page, nothing is written in it (review mode, before the sheet). `fill`: check the page, then fill it. `submit`: check everything again (the page had time to change),
    /// then press the button. `seen`: is the success text on the page?
    public enum Phase: String, Sendable {
        case check, fill, submit, seen
    }

    /// Arguments of `script` for this plan.
    public static func arguments(_ plan: FormPlan, _ phase: Phase) -> [String: Any] {
        [
            "phase": phase.rawValue,
            "origins": plan.origins,
            "fields": plan.fields.map { field -> [String: Any] in
                switch field.fill {
                case let .text(value): return ["selector": field.selector, "kind": "text", "value": value]
                case .check: return ["selector": field.selector, "kind": "check", "value": ""]
                case let .choice(value): return ["selector": field.selector, "kind": "choice", "value": value]
                }
            },
            "submit": plan.submit ?? "",
            "successText": plan.successText ?? "",
            "successPath": plan.successPath ?? "",
        ]
    }

    /// Body of an async function; answers `{ok: true, seen?: bool}` or `{ok: false, code, detail}`.
    public static let script = /* JavaScript, l10n-ignore */ #"""
    const read = (proto, name, el) => Object.getOwnPropertyDescriptor(proto, name).get.call(el);
    const write = (proto, name, el, v) => Object.getOwnPropertyDescriptor(proto, name).set.call(el, v);
    const attr = (el, n) => Element.prototype.getAttribute.call(el, n);
    const all = (sel) => Array.from(Document.prototype.querySelectorAll.call(document, sel));
    const tag = (el) => read(Element.prototype, 'localName', el);
    const protoOf = { input: HTMLInputElement.prototype, select: HTMLSelectElement.prototype,
                      textarea: HTMLTextAreaElement.prototype, button: HTMLButtonElement.prototype };
    const type = (el) => tag(el) === 'input' ? read(HTMLInputElement.prototype, 'type', el) : tag(el);
    const formOf = (el) => protoOf[tag(el)] ? read(protoOf[tag(el)], 'form', el) : null;
    const value = (el) => read(protoOf[tag(el)], 'value', el);
    const checked = (el) => read(HTMLInputElement.prototype, 'checked', el);
    const click = (el) => HTMLElement.prototype.click.call(el);
    const fire = (el) => ['input', 'change'].forEach((n) =>
        EventTarget.prototype.dispatchEvent.call(el, new Event(n, { bubbles: true })));
    const visible = (el) => Element.prototype.getClientRects.call(el).length > 0
        && getComputedStyle(el).visibility !== 'hidden';
    const nameOf = (el) => attr(el, 'name') || attr(el, 'id') || type(el);
    const same = (a, b) => a.trim().toLowerCase() === b.trim().toLowerCase();
    // Input masks may add spaces or dashes; nothing else may change.
    const bare = (s) => s.toLowerCase().replace(/[^\p{L}\p{N}]/gu, '');
    class Stop extends Error { constructor(code, detail) { super(code); this.code = code; this.detail = detail || ''; } }
    const stop = (code, detail) => { throw new Stop(code, detail); };

    const seen = () => {
        const body = read(Document.prototype, 'body', document);
        return successText !== '' && !!body && read(HTMLElement.prototype, 'innerText', body).includes(successText);
    };
    const origin = (url) => {
        try { return new URL(url, read(Node.prototype, 'baseURI', document)).origin; } catch (e) { return 'invalid'; }
    };
    const labelOf = (el) => Array.from(read(HTMLInputElement.prototype, 'labels', el) || [])
        .map((l) => read(Node.prototype, 'textContent', l)).join(' ');

    // Planned fields -> elements. `el` is the element to fill or tick.
    const resolve = () => fields.map((f) => {
        let found;
        try { found = all(f.selector); } catch (e) { stop('field_missing', f.selector); }
        if (found.length === 0) stop('field_missing', f.selector);
        const radios = found.every((e) => type(e) === 'radio')
            && new Set(found.map((e) => attr(e, 'name'))).size === 1;
        if (f.kind === 'choice' && radios) {
            const hit = found.filter((e) => same(labelOf(e), f.value) || same(value(e), f.value));
            if (hit.length !== 1) stop('option_missing', f.value);
            return { ...f, el: hit[0], group: found, t: 'radio' };
        }
        if (found.length > 1) stop('field_ambiguous', f.selector);
        const el = found[0], t = type(el);
        if (f.kind === 'check') {
            if (t !== 'checkbox' && t !== 'radio') stop('field_unsupported', f.selector);
        } else if (t === 'select') {
            const options = Array.from(read(HTMLSelectElement.prototype, 'options', el));
            const hit = options.filter((o) => same(read(HTMLOptionElement.prototype, 'value', o), f.value)
                || same(read(HTMLOptionElement.prototype, 'text', o), f.value));
            if (hit.length !== 1) stop('option_missing', f.kind === 'choice' ? f.value : f.selector);
            if (!visible(el)) stop('field_hidden', f.selector);
            return { ...f, el, t, group: [el], option: options.indexOf(hit[0]) };
        } else {
            if (f.kind !== 'text' || !['text', 'email', 'tel', 'search', 'url', 'date', 'textarea'].includes(t)) {
                stop('field_unsupported', f.selector);
            }
            if (!visible(el)) stop('field_hidden', f.selector);
        }
        return { ...f, el, t, group: [el] };
    });

    const submitter = (form) => {
        if (submit !== '') {
            let b;
            try { b = all(submit); } catch (e) { stop('no_submit'); }
            b = b.filter((e) => formOf(e) === form || Node.prototype.contains.call(form, e));
            if (b.length !== 1) stop('no_submit');
            return b[0];
        }
        return Array.from(read(HTMLFormElement.prototype, 'elements', form)).find((e) => type(e) === 'submit'
            || (tag(e) === 'button' && read(HTMLButtonElement.prototype, 'type', e) === 'submit')) || null;
    };

    // Content of other sites is blocked (`FormBlocklist`). A CAPTCHA can then never be solved here.
    const foreign = () => all('script[src], link[rel~=stylesheet i][href], iframe[src]')
        .map((e) => attr(e, 'src') || attr(e, 'href')).filter((u) => !origins.includes(origin(u)) && !/^(data|blob|about):/i.test(u));
    const captcha = () => all('[data-sitekey], .g-recaptcha, .h-captcha, .cf-turnstile').length > 0
        || all('script[src], iframe[src]').some((e) => /captcha|challenges\.cloudflare\.com\/turnstile/i.test(attr(e, 'src')));

    const check = () => {
        if (captcha()) stop('captcha');
        if (all('input[type=password i], input[type=file i]').length > 0) stop('password_or_file');
        for (const e of all('input, select')) {
            const auto = (attr(e, 'autocomplete') || '').toLowerCase();
            const id = [attr(e, 'name'), attr(e, 'id')].filter(Boolean).join(' ');
            if (/(^|\s)cc-/.test(auto) || /(credit|debit|bank|payment)[-_ ]?card|card[-_ ]?(number|num|no)\b|carte[-_ ]?(bancaire|bleue)|(^|[^a-z])(cvv2?|cvc2?|iban)([^a-z]|$)/i.test(id)) {
                stop('payment');
            }
        }
        const planned = resolve();
        const form = formOf(planned[0].el);
        if (!form || planned.some((p) => formOf(p.el) !== form)) stop('not_one_form');
        const button = submitter(form);
        const base = Array.from(all('base[target]')).map((b) => attr(b, 'target'))[0] || '';
        const action = button && attr(button, 'formaction') || attr(form, 'action') || read(Document.prototype, 'URL', document);
        const target = button && attr(button, 'formtarget') || attr(form, 'target') || base;
        if (!origins.includes(origin(action))) stop('action_offsite', origin(action));
        if (!['', '_self', '_top', '_parent'].includes(target.toLowerCase())) stop('opens_elsewhere');
        const covered = new Set(planned.flatMap((p) => p.group));
        const groups = new Set(planned.filter((p) => p.t === 'radio').map((p) => attr(p.el, 'name')));
        for (const e of read(HTMLFormElement.prototype, 'elements', form)) {
            if (!['input', 'select', 'textarea'].includes(tag(e))) continue;
            const required = attr(e, 'required') !== null || attr(e, 'aria-required') === 'true';
            if (!required || !visible(e) || covered.has(e)) continue;
            if (type(e) === 'radio' && groups.has(attr(e, 'name'))) continue;
            stop('required_not_planned', nameOf(e));
        }
        return { planned, form, button };
    };

    const fill = (p) => {
        if (p.t === 'checkbox' || p.t === 'radio') {
            if (!checked(p.el)) click(p.el);
        } else if (p.t === 'select') {
            write(HTMLSelectElement.prototype, 'selectedIndex', p.el, p.option);
            fire(p.el);
        } else {
            write(protoOf[tag(p.el)], 'value', p.el, p.value);
            fire(p.el);
        }
    };
    const holds = (p) => {
        if (p.t === 'checkbox' || p.t === 'radio') return checked(p.el);
        if (p.t === 'select') return read(HTMLSelectElement.prototype, 'selectedIndex', p.el) === p.option;
        return bare(value(p.el)) === bare(p.value);
    };

    try {
        if (phase === 'seen') return { ok: true, seen: seen() };
        let page = check();
        if (phase === 'check') return { ok: true };
        if (phase === 'fill') {
            page.planned.forEach(fill);
            await new Promise((r) => setTimeout(r, 150));
            page = check();  // filling may have revealed new required fields
        }
        for (const p of page.planned) if (!holds(p)) stop('value_changed', p.selector);
        if (phase === 'submit') {
            // A marker already there would prove nothing.
            const path = new URL(read(Document.prototype, 'URL', document)).pathname;
            if (seen() || (successPath !== '' && path.startsWith(successPath))) stop('already_confirmed');
            const { form, button } = page;
            if (!read(HTMLFormElement.prototype, 'noValidate', form)) {
                for (const e of read(HTMLFormElement.prototype, 'elements', form)) {
                    const proto = protoOf[tag(e)];
                    if (proto && !proto.checkValidity.call(e)) stop('invalid', nameOf(e));
                }
            }
            if (button) click(button); else HTMLFormElement.prototype.requestSubmit.call(form);
        }
        return { ok: true };
    } catch (e) {
        if (e instanceof Stop && ['field_missing', 'option_missing', 'no_submit', 'not_one_form'].includes(e.code)) {
            const other = foreign()[0];
            if (other) return { ok: false, code: 'blocked', detail: origin(other) };
        }
        if (e instanceof Stop) return { ok: false, code: e.code, detail: e.detail };
        return { ok: false, code: 'unexpected', detail: String(e) };
    }
    """#
}
