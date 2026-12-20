import Foundation

/// What a form page may load: its verified origins, nothing else. Trackers and any other third party never
/// see the page, so they cannot copy what is typed in it.
public enum FormBlocklist {
    /// Every kind of load except `document`: pages and frames go through `FormRunner`'s navigation policy,
    /// which cancels them and, unlike a silent block, pauses form filling.
    static let resourceTypes = [
        "image", "style-sheet", "script", "font", "media", "svg-document", "raw", "fetch", "websocket", "ping",
        "popup", "other",
    ]

    /// WebKit content rules: block everything, then allow exactly `origins` (and `data:` / `blob:`, which stay
    /// in the page). Nil if an origin is not a plain `https://host[:port]`: the page must then not be loaded.
    public static func rules(origins: [String]) -> String? {
        guard !origins.isEmpty else { return nil }
        var allowed = ["^data:", "^blob:"]
        for origin in origins {
            guard let url = URL(string: origin), FormOrigin.of(url) == origin,
                  origin.dropFirst("https://".count).allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber || ".-:".contains($0)) })
            else { return nil }
            // The final slash ends the host and port: no longer host or other port can match.
            allowed.append("^" + origin.replacingOccurrences(of: ".", with: "\\.") + "/")
        }
        func rule(_ filter: String, _ action: String) -> [String: Any] {
            ["trigger": ["url-filter": filter, "resource-type": resourceTypes], "action": ["type": action]]
        }
        let list = [rule(".*", "block")] + allowed.map { rule($0, "ignore-previous-rules") }
        guard let data = try? JSONSerialization.data(withJSONObject: list) else { return nil }
        return String(decoding: data, as: UTF8.self)
    }

    /// Peer connections are not loads, so no content rule sees them: removed before any page script runs.
    public static let noPeerConnections = """
    for (const n of ['RTCPeerConnection', 'webkitRTCPeerConnection', 'WebTransport'])
        Object.defineProperty(window, n, { value: undefined, writable: false, configurable: false });
    """
}
