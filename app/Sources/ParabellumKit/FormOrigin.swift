import Foundation

/// Origin rules of the form runner: same reading as `origin_of` in `crates/pb-privacy/src/forms.rs`.
public enum FormOrigin {
    /// `https://host[:port]`, the port only when it is not 443. Nil for anything but https, or with user info.
    public static func of(_ url: URL) -> String? {
        guard let c = URLComponents(url: url, resolvingAgainstBaseURL: true),
              c.scheme?.lowercased() == "https", c.user == nil, c.password == nil,
              let host = c.percentEncodedHost?.lowercased(), !host.isEmpty
        else { return nil }
        guard let port = c.port, port != 443 else { return "https://\(host)" }
        return "https://\(host):\(port)"
    }

    /// Exact string comparison with the plan's origins: no subdomain, no parent domain, no other port.
    public static func isAllowed(_ url: URL, _ origins: [String]) -> Bool {
        of(url).map(origins.contains) ?? false
    }

    /// What is reported (and kept in the audit log) for an address: no query nor fragment, where a page can
    /// put the values of the form, and no body for `data:` and the like.
    public static func reportable(_ url: URL) -> String {
        guard var c = URLComponents(url: url, resolvingAgainstBaseURL: true), c.host != nil else {
            return "\(url.scheme ?? "?"):"
        }
        c.query = nil
        c.fragment = nil
        c.user = nil
        c.password = nil
        return String((c.string ?? "").prefix(2048))
    }

    /// The page shows the recipe's success path (same test as the daemon's `verify`).
    public static func matchesSuccessPath(_ url: URL, _ prefix: String?) -> Bool {
        guard let prefix, let c = URLComponents(url: url, resolvingAgainstBaseURL: true) else { return false }
        return c.percentEncodedPath.hasPrefix(prefix)
    }
}
