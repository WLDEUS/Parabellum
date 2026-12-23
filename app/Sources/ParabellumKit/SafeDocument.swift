import Foundation

/// `parabellum document convert --json <file.pdf>`: a copy made only of page images (docs/SAFE-DOCUMENTS.md).
public struct SafeDocumentReport: Codable, Sendable, Hashable {
    public let source: String
    /// The image-only copy: the only file the app ever offers to open.
    public let output: String
    public let pages: Int
    public let pagesTotal: Int
    public let truncated: Bool
    public let annotationsSkipped: Bool
    public let sizeBytes: Int64

    enum CodingKeys: String, CodingKey {
        case source, output, pages, truncated
        case pagesTotal = "pages_total"
        case annotationsSkipped = "annotations_skipped"
        case sizeBytes = "size_bytes"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        source = try c.decodeOr(.source, "")
        output = try c.decode(String.self, forKey: .output)
        guard output.hasPrefix("/"), output != source else {
            throw DecodingError.dataCorruptedError(forKey: .output, in: c, debugDescription: "invalid output path")
        }
        pages = try c.decodeOr(.pages, 0)
        pagesTotal = try c.decodeOr(.pagesTotal, pages)
        truncated = try c.decodeOr(.truncated, false)
        annotationsSkipped = try c.decodeOr(.annotationsSkipped, false)
        sizeBytes = try c.decodeOr(.sizeBytes, Int64(0))
    }

    private struct ErrorEnvelope: Decodable {
        struct Body: Decodable {
            let code: String
        }

        let error: Body
    }

    /// Stdout of the CLI: a report, or `{"error":{"code","message"}}` thrown as `SafeDocumentError`.
    public static func parse(_ data: Data) throws -> SafeDocumentReport {
        let decoder = JSONDecoder()
        if let failure = try? decoder.decode(ErrorEnvelope.self, from: data) {
            throw SafeDocumentError(code: failure.error.code)
        }
        guard let report = try? decoder.decode(SafeDocumentReport.self, from: data) else {
            throw SafeDocumentError(code: "unknown")
        }
        return report
    }
}

/// Failed conversion. The text shown comes from the code only, never from the CLI's own message.
public struct SafeDocumentError: Error, Equatable, LocalizedError, Sendable {
    public let code: String

    public init(code: String) {
        self.code = code
    }

    public var errorDescription: String? {
        switch code {
        case "as_root":
            return String(localized: "Parabellum refuse de convertir un document avec les droits administrateur. Relance l'app normalement.")
        case "not_found":
            return String(localized: "Le fichier est introuvable : il a peut-être été déplacé ou supprimé.")
        case "not_regular":
            return String(localized: "Ce n'est pas un fichier ordinaire (dossier ou raccourci) : choisis directement le PDF.")
        case "too_large":
            return String(localized: "Ce document est trop gros : la limite est de 100 Mo.")
        case "unsupported":
            return String(localized: "Seuls les PDF peuvent être convertis. Pour un document Word, demande un PDF à l'expéditeur, ou n'ouvre pas le fichier.")
        case "protected":
            return String(localized: "Ce PDF est protégé par un mot de passe : il ne peut pas être converti. N'ouvre pas l'original si tu doutes de sa provenance.")
        case "invalid":
            return String(localized: "Ce PDF est abîmé ou mal formé : il ne peut pas être converti. N'ouvre pas l'original.")
        case "crashed", "timeout", "memory", "protocol":
            return String(localized: "La conversion a échoué à cause du document. N'ouvre pas ce fichier.")
        case "isolation":
            return String(localized: "L'isolation n'a pas pu être mise en place : le document n'a pas été converti. N'ouvre pas l'original.")
        case "output":
            return String(localized: "La copie n'a pas pu être enregistrée à côté de l'original. Vérifie l'espace libre et les droits du dossier, ou déplace le PDF ailleurs.")
        case "unavailable":
            return String(localized: "La conversion n'est pas disponible sur ce Mac.")
        default:
            return String(localized: "La conversion a échoué. N'ouvre pas l'original si tu doutes de sa provenance.")
        }
    }
}

extension ParabellumCLI {
    /// `parabellum document convert <file>`, run as the user. The CLI stops itself after 3 minutes.
    public static func convertDocument(_ path: String) async throws -> SafeDocumentReport {
        let data = try await runJSON(["document", "convert", path], timeout: 240)
        return try SafeDocumentReport.parse(data)
    }
}
