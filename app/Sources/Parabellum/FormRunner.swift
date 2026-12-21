import AppKit
import CryptoKit
import ParabellumKit
import WebKit

enum FormRunError: Error, Equatable {
    /// The page asked for an address outside the plan's origins.
    case offsite
    case certificate
    case http(Int)
    case load(String)
    case timeout
    /// The blocking rules could not be installed: the page is not opened without them.
    case unprotected
    case page(FormPageProblem)

    var message: String {
        switch self {
        case .offsite: return String(localized: "la page a quitté les adresses vérifiées")
        case .certificate: return String(localized: "certificat du site refusé")
        case let .http(code): return String(localized: "le site répond par une erreur (\(code))")
        case let .load(detail): return String(localized: "page non chargée : \(detail)")
        case .timeout: return String(localized: "la page n'a pas répondu à temps")
        case .unprotected: return String(localized: "blocage des autres sites indisponible : page non ouverte")
        case let .page(problem): return problem.message
        }
    }
}

/// Runs one `FormPlan` in a throwaway, off-screen web view: no cookie or cache kept, no window, no download,
/// no file picker, nothing loaded from another site (`FormBlocklist`), and no navigation (redirects and
/// frames included) outside the plan's exact origins. The
/// first attempt to leave them stops everything for good; the address is reported so that the daemon pauses.
@MainActor
final class FormRunner: NSObject, WKNavigationDelegate, WKUIDelegate {
    private let plan: FormPlan
    private let webView: WKWebView
    private let window: NSWindow
    private var loading: CheckedContinuation<Void, Error>?
    private var certificateRefused = false
    /// Navigations started since the button was pressed (0: whatever was blocked had not left yet).
    private var navigationsSinceSubmit = 0

    /// First refused address.
    private(set) var offsite: URL?
    private(set) var submitted = false
    private(set) var successTextSeen = false
    private(set) var tlsSha256 = ""

    static let loadTimeout: TimeInterval = 30
    static let successTimeout: TimeInterval = 20
    /// Pages that build their form with scripts.
    static let formTimeout: TimeInterval = 5

    init(plan: FormPlan) {
        self.plan = plan
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .nonPersistent()
        config.preferences.javaScriptCanOpenWindowsAutomatically = false
        config.mediaTypesRequiringUserActionForPlayback = .all
        config.userContentController.addUserScript(
            WKUserScript(source: FormBlocklist.noPeerConnections, injectionTime: .atDocumentStart, forMainFrameOnly: false)
        )
        let frame = NSRect(x: 0, y: 0, width: 1024, height: 900)
        webView = WKWebView(frame: frame, configuration: config)
        window = NSWindow(contentRect: frame, styleMask: [.borderless], backing: .buffered, defer: false)
        super.init()
        window.isReleasedWhenClosed = false
        window.setFrameOrigin(NSPoint(x: -20_000, y: -20_000))
        window.contentView = webView
        webView.navigationDelegate = self
        webView.uiDelegate = self
    }

    func close() {
        webView.stopLoading()
        webView.navigationDelegate = nil
        webView.uiDelegate = nil
        finishLoading(.failure(FormRunError.timeout))
        window.close()
    }

    /// Loads the page, checks it and fills it. `html`: page content for tests (same address, no network).
    /// `fill: false` (review mode): the page is only loaded, no script of ours touches its fields; `fillPage()`
    /// does it once the user has pressed "Envoyer".
    func prepare(html: String? = nil, fill: Bool = true) async throws {
        guard let url = URL(string: plan.url), FormOrigin.isAllowed(url, plan.origins) else {
            offsite = URL(string: plan.url)
            throw FormRunError.offsite
        }
        try await blockOtherSites()
        let timeout = Task { [weak self] in
            try await Task.sleep(nanoseconds: UInt64(Self.loadTimeout * 1_000_000_000))
            self?.finishLoading(.failure(FormRunError.timeout))
        }
        defer { timeout.cancel() }
        try await withCheckedThrowingContinuation { (c: CheckedContinuation<Void, Error>) in
            loading = c
            if let html {
                webView.loadHTMLString(html, baseURL: url)
            } else {
                webView.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: Self.loadTimeout))
            }
        }
        if fill { try await fillPage() } else { try await checkPage() }
    }

    /// Checks the loaded page without writing anything in it (same retries as `fillPage()`): a page the plan
    /// cannot fill is refused before the review sheet.
    func checkPage() async throws {
        try await settle(.check)
    }

    /// Checks the loaded page and fills it from the plan (retries while the site's own scripts build the form).
    func fillPage() async throws {
        // An attempt to leave during the review must not let the page be filled.
        if offsite != nil { throw FormRunError.offsite }
        try await settle(.fill)
    }

    private func settle(_ phase: FormPage.Phase) async throws {
        let deadline = Date().addingTimeInterval(Self.formTimeout)
        while true {
            let problem = FormPageProblem(try await run(phase))
            if offsite != nil { throw FormRunError.offsite }
            guard let problem else { return }
            // Scripts of the site itself may still be building the form.
            switch problem {
            case .fieldMissing, .blocked: break
            default: throw FormRunError.page(problem)
            }
            guard Date() < deadline else { throw FormRunError.page(problem) }
            try await Task.sleep(nanoseconds: 300_000_000)
        }
    }

    private func blockOtherSites() async throws {
        guard let rules = FormBlocklist.rules(origins: plan.origins),
              let list = try? await WKContentRuleListStore.default().compileContentRuleList(
                  forIdentifier: "parabellum-form", encodedContentRuleList: rules
              )
        else { throw FormRunError.unprotected }
        webView.configuration.userContentController.add(list)
    }

    /// Checks the page again, presses the button and waits for the success marker. Returning normally does
    /// not mean success: the daemon decides from `fill(_:)`.
    func submit() async throws {
        if offsite != nil { throw FormRunError.offsite }
        // From here on, an unclear answer counts as sent: the request goes back to the user, never twice out.
        submitted = true
        navigationsSinceSubmit = 0
        if let answer = try? await run(.submit), let problem = FormPageProblem(answer) {
            submitted = false
            throw offsite != nil ? FormRunError.offsite : FormRunError.page(problem)
        }
        let deadline = Date().addingTimeInterval(Self.successTimeout)
        while Date() < deadline {
            if offsite != nil { throw FormRunError.offsite }
            if plan.successText != nil, let answer = try? await run(.seen) as? [String: Any], answer["seen"] as? Bool == true {
                successTextSeen = true
                return
            }
            if !webView.isLoading, let url = webView.url, FormOrigin.matchesSuccessPath(url, plan.successPath) {
                return
            }
            try? await Task.sleep(nanoseconds: 400_000_000)
        }
        if offsite != nil { throw FormRunError.offsite }
    }

    /// Writes what happened into the report for the daemon.
    func fill(_ result: inout FormResult) {
        result.submitted = submitted
        result.successTextSeen = successTextSeen
        result.tlsSha256 = tlsSha256
        if let url = offsite ?? (submitted ? webView.url : nil) {
            result.finalUrl = FormOrigin.reportable(url)
        }
    }

    /// The whole page, as filled.
    func snapshot() async -> NSImage? {
        let height = try? await webView.callAsyncJavaScript(
            "return document.documentElement.scrollHeight", contentWorld: .defaultClient
        ) as? Double
        webView.frame.size.height = min(max(height ?? 900, 900), 6000)
        let config = WKSnapshotConfiguration()
        config.rect = webView.bounds
        return try? await webView.takeSnapshot(configuration: config)
    }

    /// Value of a JavaScript expression read in the page (tests: what is in the fields right now).
    #if DEBUG
    func pageValue(_ expression: String) async throws -> String? {
        try await webView.callAsyncJavaScript("return \(expression)", contentWorld: .defaultClient) as? String
    }
    #endif

    private func run(_ phase: FormPage.Phase) async throws -> Any? {
        try await webView.callAsyncJavaScript(
            "const {phase, origins, fields, submit, successText, successPath} = args;\n" + FormPage.script,
            arguments: ["args": FormPage.arguments(plan, phase)],
            contentWorld: .defaultClient
        )
    }

    private func finishLoading(_ result: Result<Void, Error>) {
        loading?.resume(with: result)
        loading = nil
    }

    private func refuse(_ url: URL, sent: Bool = true) {
        guard offsite == nil else { return }
        offsite = url
        if !sent { submitted = false }
        finishLoading(.failure(FormRunError.offsite))
        // Not from inside the policy callback.
        DispatchQueue.main.async { [webView] in webView.stopLoading() }
    }

    // MARK: Navigation

    func webView(
        _ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
        decisionHandler: @escaping @MainActor (WKNavigationActionPolicy) -> Void
    ) {
        guard offsite == nil, let url = action.request.url else { return decisionHandler(.cancel) }
        // An empty frame goes nowhere: not loaded, not an attempt to leave.
        if url.scheme == "about" { return decisionHandler(.cancel) }
        guard FormOrigin.isAllowed(url, plan.origins) else {
            // The form itself was aimed elsewhere and nothing had left: it was not sent.
            refuse(url, sent: !(action.navigationType == .formSubmitted && navigationsSinceSubmit == 0))
            return decisionHandler(.cancel)
        }
        // No target frame: a new window.
        guard !action.shouldPerformDownload, action.targetFrame != nil else { return decisionHandler(.cancel) }
        decisionHandler(.allow)
    }

    func webView(
        _ webView: WKWebView, decidePolicyFor response: WKNavigationResponse,
        decisionHandler: @escaping @MainActor (WKNavigationResponsePolicy) -> Void
    ) {
        guard offsite == nil, let url = response.response.url else { return decisionHandler(.cancel) }
        guard FormOrigin.isAllowed(url, plan.origins) else {
            refuse(url)
            return decisionHandler(.cancel)
        }
        let http = response.response as? HTTPURLResponse
        let attachment = http?.value(forHTTPHeaderField: "Content-Disposition")?.lowercased().hasPrefix("attachment") ?? false
        guard response.canShowMIMEType, !attachment else { return decisionHandler(.cancel) }
        if response.isForMainFrame, loading != nil, let code = http?.statusCode, code >= 400 {
            finishLoading(.failure(FormRunError.http(code)))
            return decisionHandler(.cancel)
        }
        decisionHandler(.allow)
    }

    func webView(_ webView: WKWebView, didStartProvisionalNavigation navigation: WKNavigation!) {
        if submitted { navigationsSinceSubmit += 1 }
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        finishLoading(.success(()))
    }

    func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        loadFailed(error)
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        loadFailed(error)
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        finishLoading(.failure(FormRunError.load("WebKit")))
    }

    private func loadFailed(_ error: Error) {
        finishLoading(.failure(certificateRefused ? FormRunError.certificate : FormRunError.load(error.localizedDescription)))
    }

    /// Only a certificate the system trusts; no client certificate, no password prompt.
    func webView(
        _ webView: WKWebView, didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping @MainActor (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust, let trust = space.serverTrust else {
            return completionHandler(.cancelAuthenticationChallenge, nil)
        }
        let formHost = space.host.lowercased() == URL(string: plan.url)?.host?.lowercased()
        // May go to the network (revocation, intermediates): never on the main thread.
        let queue = DispatchQueue.global(qos: .userInitiated)
        queue.async {
            SecTrustEvaluateAsyncWithError(trust, queue) { trust, trusted, _ in
                let leaf = (SecTrustCopyCertificateChain(trust) as? [SecCertificate])?.first
                let hash = leaf.map { SHA256.hash(data: SecCertificateCopyData($0) as Data).map { String(format: "%02x", $0) }.joined() }
                DispatchQueue.main.async { [weak self] in
                    if formHost {
                        if trusted { self?.tlsSha256 = hash ?? "" } else { self?.certificateRefused = true }
                    }
                    completionHandler(trusted ? .performDefaultHandling : .cancelAuthenticationChallenge, nil)
                }
            }
        }
    }

    // MARK: No window, no file, no camera

    func webView(
        _ webView: WKWebView, createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction, windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        nil
    }

    func webView(
        _ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters, initiatedByFrame frame: WKFrameInfo,
        completionHandler: @escaping @MainActor ([URL]?) -> Void
    ) {
        completionHandler(nil)
    }

    func webView(
        _ webView: WKWebView, requestMediaCapturePermissionFor origin: WKSecurityOrigin, initiatedByFrame frame: WKFrameInfo,
        type: WKMediaCaptureType, decisionHandler: @escaping @MainActor (WKPermissionDecision) -> Void
    ) {
        decisionHandler(.deny)
    }
}
