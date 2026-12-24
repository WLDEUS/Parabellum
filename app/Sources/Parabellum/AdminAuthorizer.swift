import Foundation
import ParabellumKit
import Security

enum AdminAuthorizationError: Error, Equatable, LocalizedError {
    /// The user closed the password / Touch ID prompt.
    case cancelled
    /// Wrong credentials or not an administrator.
    case denied
    case failed(OSStatus)

    var errorDescription: String? {
        switch self {
        case .cancelled:
            return String(localized: "Action annulée : autorisation administrateur non accordée.")
        case .denied:
            return String(localized: "Autorisation administrateur refusée.")
        case .failed(let status):
            return String(localized: "Impossible d'obtenir l'autorisation administrateur (erreur \(status)).")
        }
    }
}

/// Obtains administrator approval for `DaemonProtocol.adminRight` (password / Touch ID prompt drawn by
/// SecurityAgent, which synthetic input cannot drive) and hands out its `AuthorizationExternalForm`
/// (base64) for the `auth` field of `Request.requiresAdmin` commands.
///
/// The `AuthorizationRef` is kept ~5 minutes and reused: the right is not shared, so the daemon still
/// re-checks it on every request. All Security calls run on one serial queue (the prompt blocks).
final class AdminAuthorizer: @unchecked Sendable {
    static let defaultPrompt = String(localized: "Parabellum a besoin de votre autorisation pour réduire la protection.")
    /// How long an obtained authorization is reused before asking again.
    let lifetime: TimeInterval

    private let queue = DispatchQueue(label: "com.wldeus.parabellum.authorization", qos: .userInitiated)
    // Only touched on `queue`.
    private var authorizationRef: AuthorizationRef?
    private var externalForm: String?
    private var obtainedAt: Date?

    init(lifetime: TimeInterval = 300) {
        self.lifetime = lifetime
    }

    deinit {
        if let authorizationRef {
            _ = AuthorizationFree(authorizationRef, [.destroyRights])
        }
    }

    /// Base64 external form of an authorization holding the admin right. May show the system prompt.
    func authorization(prompt: String = AdminAuthorizer.defaultPrompt) async throws -> String {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<String, Error>) in
            queue.async {
                do {
                    continuation.resume(returning: try self.obtain(prompt: prompt))
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    /// Forget the cached authorization (the daemon rejected it, e.g. expired): the next call prompts again.
    func invalidate() {
        queue.async {
            self.reset()
        }
    }

    // MARK: - On `queue`

    private func obtain(prompt: String) throws -> String {
        if let externalForm, let obtainedAt, authorizationRef != nil, Date().timeIntervalSince(obtainedAt) < lifetime {
            return externalForm
        }
        reset()

        var created: AuthorizationRef?
        let createStatus = AuthorizationCreate(nil, nil, [], &created)
        guard createStatus == 0, let reference = created else {
            throw AdminAuthorizationError.failed(createStatus)
        }

        let copyStatus = Self.copyAdminRight(reference, prompt: prompt)
        guard copyStatus == 0 else {
            _ = AuthorizationFree(reference, [.destroyRights])
            if Int(copyStatus) == Int(errAuthorizationCanceled) {
                throw AdminAuthorizationError.cancelled
            }
            if Int(copyStatus) == Int(errAuthorizationDenied) {
                throw AdminAuthorizationError.denied
            }
            throw AdminAuthorizationError.failed(copyStatus)
        }

        var form = AuthorizationExternalForm()
        let formStatus = AuthorizationMakeExternalForm(reference, &form)
        guard formStatus == 0 else {
            _ = AuthorizationFree(reference, [.destroyRights])
            throw AdminAuthorizationError.failed(formStatus)
        }
        // 32 bytes (kAuthorizationExternalFormLength).
        let encoded = withUnsafeBytes(of: form) { Data($0) }.base64EncodedString()

        authorizationRef = reference
        externalForm = encoded
        obtainedAt = Date()
        return encoded
    }

    /// `AuthorizationCopyRights` for the admin right with a French prompt (blocks until the user answers).
    private static func copyAdminRight(_ reference: AuthorizationRef, prompt: String) -> OSStatus {
        DaemonProtocol.adminRight.withCString { rightName -> OSStatus in
            kAuthorizationEnvironmentPrompt.withCString { promptKey -> OSStatus in
                prompt.withCString { promptText -> OSStatus in
                    var rightItem = AuthorizationItem(name: rightName, valueLength: 0, value: nil, flags: 0)
                    var promptItem = AuthorizationItem(
                        name: promptKey,
                        valueLength: strlen(promptText),
                        value: UnsafeMutableRawPointer(mutating: UnsafeRawPointer(promptText)),
                        flags: 0
                    )
                    return withUnsafeMutablePointer(to: &rightItem) { rightPointer -> OSStatus in
                        withUnsafeMutablePointer(to: &promptItem) { promptPointer -> OSStatus in
                            var rights = AuthorizationRights(count: 1, items: rightPointer)
                            var environment = AuthorizationEnvironment(count: 1, items: promptPointer)
                            let flags: AuthorizationFlags = [.interactionAllowed, .extendRights, .preAuthorize]
                            return AuthorizationCopyRights(reference, &rights, &environment, flags, nil)
                        }
                    }
                }
            }
        }
    }

    private func reset() {
        if let authorizationRef {
            _ = AuthorizationFree(authorizationRef, [.destroyRights])
        }
        authorizationRef = nil
        externalForm = nil
        obtainedAt = nil
    }
}

extension Request {
    /// French end of "Parabellum a besoin de votre autorisation pour …" shown in the system prompt.
    var adminPromptReason: String {
        switch self {
        case .restore: return String(localized: "restaurer un fichier mis en quarantaine")
        case .deleteQuarantined: return String(localized: "supprimer définitivement un fichier en quarantaine")
        case .reportFalsePositive: return String(localized: "autoriser un fichier signalé comme faux positif")
        case .setConfig: return String(localized: "modifier les réglages de protection")
        case .getConfig: return String(localized: "afficher les secrets des réglages")
        case .quarantinePath: return String(localized: "mettre un fichier en quarantaine")
        case .setPersistenceStatus: return String(localized: "modifier un élément de persistance")
        case .setDns: return String(localized: "désactiver le blocage DNS")
        case .dnsPause: return String(localized: "mettre le blocage DNS en pause")
        case .setProtection: return String(localized: "mettre la protection en pause")
        case .setDeviceTrust: return String(localized: "faire confiance à un périphérique")
        case .setComponentAutoUpdate: return String(localized: "désactiver la mise à jour automatique d'un composant")
        case .resolveAlert: return String(localized: "appliquer cette action sur l'alerte")
        case .vpnDisconnect: return String(localized: "couper le VPN")
        case .vpnImportProfile: return String(localized: "changer le serveur VPN (tout le trafic passera par lui)")
        case .vpnRemoveProfile: return String(localized: "supprimer le profil VPN")
        case .vpnKeyCreate: return String(localized: "créer une clé VPN (elle pourra se connecter à ce Mac)")
        case .vpnKeyRevoke: return String(localized: "révoquer une clé VPN")
        case .vpnKeyUse: return String(localized: "changer la sortie du VPN (tout le trafic passera par elle)")
        case .setNetworkTrust: return String(localized: "faire confiance à ce réseau (le VPN automatique ne s'y activera plus)")
        case .restoreFromSnapshot: return String(localized: "restaurer un fichier depuis un instantané")
        case .purgeSnapshots: return String(localized: "supprimer des instantanés Time Machine locaux (points de restauration, protection anti-rançongiciel comprise)")
        case .privacyGetProfile: return String(localized: "afficher ton identité enregistrée")
        case .privacySetProfile: return String(localized: "modifier l'identité utilisée pour les demandes RGPD")
        case .privacyStartRemoval: return String(localized: "envoyer des demandes d'effacement en ton nom")
        case .privacyDraft: return String(localized: "préparer un e-mail de demande d'effacement (il contient ton identité)")
        case .privacyFormPlan: return String(localized: "remplir le formulaire d'un organisme avec ton identité")
        case .privacySetFormsSettings: return String(localized: "activer l'envoi des formulaires en ton nom")
        case .privacyFormsResume: return String(localized: "reprendre l'envoi des formulaires")
        case .privacyComplaint: return String(localized: "préparer une plainte CNIL (elle contient ton identité)")
        // Intelligence
        case .intelAllowDomain: return String(localized: "autoriser ce domaine (le modèle ne le signalera plus)")
        case .intelMarkNormal: return String(localized: "ajouter ce comportement à la référence")
        case .intelResetBaseline: return String(localized: "effacer la référence comportementale")
        // Rust-review fixes: scans outside the user's own folders need approval (daemon answers auth_required).
        case .scan: return String(localized: "analyser un dossier système, protégé ou d'un autre utilisateur")
        // Travel mode
        case .travelDisable: return String(localized: "désactiver le mode Voyage ou Haut risque et rétablir les réglages d'avant")
        // Panic button
        case .panicRestoreNetwork: return String(localized: "rétablir le réseau coupé par le bouton panique")
        // Tor mode
        case .torDisable: return String(localized: "désactiver le mode Tor (les apps choisies se connecteront en direct)")
        case .torRemoveApp: return String(localized: "retirer une app du mode Tor (elle se connectera en direct)")
        // Traces of this Mac
        case .identityRestore: return String(localized: "rétablir le nom du Mac et les réglages d'avant")
        default: return String(localized: "réduire la protection")
        }
    }

    var adminPrompt: String {
        String(localized: "Parabellum a besoin de votre autorisation pour \(adminPromptReason).")
    }
}
