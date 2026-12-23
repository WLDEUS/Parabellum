import Darwin
import Foundation

/// Locks the screen at once, then checks that the session really is locked.
enum ScreenLock {
    private typealias LockNow = @convention(c) () -> Int32

    /// What the Apple menu's « Verrouiller l'écran » calls (private but long-standing), looked up at run
    /// time so that a missing symbol only means the fallback is used.
    private static func lockFunction() -> LockNow? {
        guard let handle = dlopen("/System/Library/PrivateFrameworks/login.framework/login", RTLD_LAZY),
              let symbol = dlsym(handle, "SACLockScreenImmediate") else { return nil }
        return unsafeBitCast(symbol, to: LockNow.self)
    }

    /// True only once the window server says the session is locked. At most about 6 s; never blocks the
    /// caller's thread.
    static func lock() async -> Bool {
        if VaultStore.screenIsReallyLocked() { return true }
        // Not awaited: the session state is what counts, and a stuck call must not hold the result.
        DispatchQueue.global(qos: .userInteractive).async {
            if let lockNow = lockFunction() {
                _ = lockNow()
            } else {
                sleepDisplay()
            }
        }
        if await waitUntilLocked(seconds: 2) { return true }
        // Locks when « Exiger le mot de passe » is set to immediately; checked below.
        DispatchQueue.global(qos: .userInteractive).async { sleepDisplay() }
        return await waitUntilLocked(seconds: 4)
    }

    private static func sleepDisplay() {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/pmset")
        process.arguments = ["displaysleepnow"]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        do {
            try process.run()
            process.waitUntilExit()
        } catch {
            // Reported as « not locked » by the check that follows.
        }
    }

    private static func waitUntilLocked(seconds: Int) async -> Bool {
        for _ in 0..<(seconds * 10) {
            if VaultStore.screenIsReallyLocked() { return true }
            try? await Task.sleep(nanoseconds: 100_000_000)
        }
        return VaultStore.screenIsReallyLocked()
    }
}
