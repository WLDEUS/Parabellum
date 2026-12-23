import AppKit
import Carbon.HIToolbox
import Foundation
import ParabellumKit

/// 'PBPK', and the only hot key registered under it.
private let panicHotKeySignature: OSType = 0x5042_504B
private let panicHotKeyNumber: UInt32 = 1

/// Carbon callback (main thread): forwards our own hot key, leaves any other to the next handler.
private func panicHotKeyHandler(
    _ next: EventHandlerCallRef?,
    _ event: EventRef?,
    _ context: UnsafeMutableRawPointer?
) -> OSStatus {
    guard let event, let context else { return OSStatus(eventNotHandledErr) }
    var hotKeyID = EventHotKeyID()
    let status = GetEventParameter(
        event,
        EventParamName(kEventParamDirectObject),
        EventParamType(typeEventHotKeyID),
        nil,
        MemoryLayout<EventHotKeyID>.size,
        nil,
        &hotKeyID
    )
    guard status == 0, hotKeyID.signature == panicHotKeySignature, hotKeyID.id == panicHotKeyNumber else {
        return OSStatus(eventNotHandledErr)
    }
    let pressed = GetEventKind(event) == UInt32(kEventHotKeyPressed)
    let time = GetEventTime(event)
    let hotKey = Unmanaged<GlobalHotKey>.fromOpaque(context).takeUnretainedValue()
    MainActor.assumeIsolated {
        hotKey.handle(pressed: pressed, at: time)
    }
    return 0
}

/// ⌃⌥⌘P held for one second, from any app. Carbon hot keys need no Accessibility / Input Monitoring
/// permission: the system only tells us about this very combination. The owner must keep the object alive
/// while it is registered (`unregister()` before letting it go).
@MainActor
final class GlobalHotKey {
    nonisolated static let display = "⌃⌥⌘P"

    private let onHeld: @MainActor () -> Void
    private var hold = PanicHold()
    private var timer: Timer?
    private var lastTick: TimeInterval = 0
    private var activity: NSObjectProtocol?
    private var hotKeyRef: EventHotKeyRef?
    private var handlerRef: EventHandlerRef?

    init(onHeld: @escaping @MainActor () -> Void) {
        self.onHeld = onHeld
    }

    /// 0 when registered (or already registered), else the system error.
    func register() -> OSStatus {
        guard hotKeyRef == nil else { return 0 }
        let events = [
            EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed)),
            EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyReleased)),
        ]
        let context = Unmanaged.passUnretained(self).toOpaque()
        var handler: EventHandlerRef?
        let installed = InstallEventHandler(
            GetApplicationEventTarget(), panicHotKeyHandler, events.count, events, context, &handler
        )
        guard installed == 0 else { return installed }
        handlerRef = handler
        // Physical key P: the same place on every keyboard layout.
        var reference: EventHotKeyRef?
        let registered = RegisterEventHotKey(
            UInt32(kVK_ANSI_P),
            UInt32(controlKey | optionKey | cmdKey),
            EventHotKeyID(signature: panicHotKeySignature, id: panicHotKeyNumber),
            GetApplicationEventTarget(),
            0,
            &reference
        )
        guard registered == 0, let reference else {
            unregister()
            return registered == 0 ? OSStatus(eventNotHandledErr) : registered
        }
        hotKeyRef = reference
        return 0
    }

    func unregister() {
        reset()
        if let hotKeyRef {
            _ = UnregisterEventHotKey(hotKeyRef)
        }
        if let handlerRef {
            _ = RemoveEventHandler(handlerRef)
        }
        hotKeyRef = nil
        handlerRef = nil
    }

    fileprivate func handle(pressed: Bool, at time: TimeInterval) {
        if pressed {
            // Still held with its timer gone: a press whose end was missed.
            if timer == nil { hold.cancel() }
            guard !hold.isHeld else { return }
            hold.press(at: time)
            startTimer()
        } else {
            let fires = hold.release(at: time)
            stopTimer()
            if fires { onHeld() }
        }
    }

    /// A run loop timer in the common modes, not a `Task`: it also runs while a menu or an alert of the app
    /// is open.
    private func startTimer() {
        stopTimer()
        lastTick = GetCurrentEventTime()
        // No App Nap while the keys are held: the app is usually in the background.
        activity = ProcessInfo.processInfo.beginActivity(options: .userInitiatedAllowingIdleSystemSleep, reason: "panic hold")
        let timer = Timer(timeInterval: 0.05, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    private func stopTimer() {
        timer?.invalidate()
        timer = nil
        if let activity {
            ProcessInfo.processInfo.endActivity(activity)
        }
        activity = nil
    }

    private func tick() {
        let now = GetCurrentEventTime()
        let gap = now - lastTick
        lastTick = now
        // The app was stuck for a moment: a release may be waiting in the event queue, let it go first so
        // that a short press never fires.
        guard gap < 0.4 else { return }
        // The release can be lost: the login window gets it once the screen is locked. The modifiers are read
        // from the keyboard itself, so that a lost release neither fires nor blocks the next press.
        guard Self.modifiersAreDown, !VaultStore.screenIsReallyLocked() else {
            reset()
            return
        }
        if hold.update(at: now) {
            // The timer goes on until the keys are up: it is what ends this press.
            onHeld()
        }
    }

    /// Forgets the press in progress.
    func reset() {
        hold.cancel()
        stopTimer()
    }

    private static var modifiersAreDown: Bool {
        NSEvent.modifierFlags.isSuperset(of: [.control, .option, .command])
    }
}
