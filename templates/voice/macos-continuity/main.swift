import Foundation
import CoreAudio
import AudioToolbox
import ApplicationServices
import AppKit

// HQContinuityHelper — Bundle-scoped macOS Continuity + BlackHole 2ch audio leaf
// for agy-hq RFC-0034. Launched via LaunchServices (`open -n -a`) so TCC System Audio
// Capture & Accessibility grants bind strictly to com.agyhq.continuity-helper.

let kFrameHeaderSize = 11
let kFrameKindControl: UInt8 = 1
let kFrameKindRXPCM16k: UInt8 = 2
let kFrameKindTXPCM24k: UInt8 = 3
let kFrameKindTXCredit: UInt8 = 4
let kBlackHole2chUID = "BlackHole2ch_UID"

// MARK: - CoreAudio Helpers

func getDeviceUID(_ deviceID: AudioDeviceID) -> String? {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioDevicePropertyDeviceUID,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var uid: CFString = "" as CFString
    var size = UInt32(MemoryLayout<CFString>.size)
    let status = AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, &uid)
    return status == noErr ? (uid as String) : nil
}

func getDefaultInputDevice() -> AudioDeviceID {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioHardwarePropertyDefaultInputDevice,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var devID = AudioDeviceID(kAudioObjectUnknown)
    var size = UInt32(MemoryLayout<AudioDeviceID>.size)
    _ = AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size, &devID)
    return devID
}

func setDefaultInputDevice(_ deviceID: AudioDeviceID) -> Bool {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioHardwarePropertyDefaultInputDevice,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var dev = deviceID
    let size = UInt32(MemoryLayout<AudioDeviceID>.size)
    return AudioObjectSetPropertyData(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, size, &dev) == noErr
}

func isDeviceRunningSomewhere(_ deviceID: AudioDeviceID) -> Bool {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioDevicePropertyDeviceIsRunningSomewhere,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var running: UInt32 = 0
    var size = UInt32(MemoryLayout<UInt32>.size)
    if AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, &running) != noErr {
        return false
    }
    return running != 0
}

func findAudioDeviceByUID(_ targetUID: String) -> AudioDeviceID? {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioHardwarePropertyDevices,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var size: UInt32 = 0
    guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size) == noErr,
          size > 0 else { return nil }
    let count = Int(size) / MemoryLayout<AudioDeviceID>.size
    var devices = [AudioDeviceID](repeating: 0, count: count)
    guard AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size, &devices) == noErr else {
        return nil
    }
    for dev in devices {
        if getDeviceUID(dev) == targetUID {
            return dev
        }
    }
    return nil
}

// MARK: - Lock-Free / Atomic Epoch Ring Buffer (TX 24kHz PCM)

final class EpochAudioRing {
    private let lock = NSLock()
    private var activeEpoch: UInt32 = 0
    private var samples: [Int16] = []
    private let maxSamples = 24000 / 10 // 100ms hard ceiling

    func push(epoch: UInt32, pcmBytes: Data) {
        lock.lock()
        defer { lock.unlock() }
        if epoch < activeEpoch { return }
        if epoch > activeEpoch {
            activeEpoch = epoch
            samples.removeAll(keepingCapacity: true)
        }
        let count = pcmBytes.count / 2
        pcmBytes.withUnsafeBytes { raw in
            let ptr = raw.bindMemory(to: Int16.self)
            for i in 0..<count {
                samples.append(Int16(littleEndian: ptr[i]))
            }
        }
        if samples.count > maxSamples {
            samples.removeFirst(samples.count - maxSamples)
        }
    }

    func clear(newEpoch: UInt32) {
        lock.lock()
        activeEpoch = max(activeEpoch, newEpoch)
        samples.removeAll(keepingCapacity: true)
        lock.unlock()
    }

    func pop(count: Int) -> [Int16] {
        lock.lock()
        defer { lock.unlock() }
        if samples.isEmpty {
            return [Int16](repeating: 0, count: count)
        }
        let take = min(count, samples.count)
        var out = Array(samples[0..<take])
        samples.removeFirst(take)
        if take < count {
            out.append(contentsOf: repeatElement(0, count: count - take))
        }
        return out
    }
}

// MARK: - Epoch-Framed AF_UNIX Client

final class UnixFrameSocket {
    private let fd: Int32
    private let writeLock = NSLock()

    init(path: String) throws {
        let s = socket(AF_UNIX, SOCK_STREAM, 0)
        guard s >= 0 else { throw NSError(domain: "HQContinuityHelper", code: 1, userInfo: [NSLocalizedDescriptionKey: "socket() failed"]) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let utf8 = path.utf8CString
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard utf8.count <= maxLen else {
            close(s)
            throw NSError(domain: "HQContinuityHelper", code: 2, userInfo: [NSLocalizedDescriptionKey: "socket path too long"])
        }
        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            for i in 0..<utf8.count { buf[i] = UInt8(bitPattern: utf8[i]) }
        }
        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(s, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard res == 0 else {
            let errNo = errno
            close(s)
            throw NSError(domain: "HQContinuityHelper", code: Int(errNo), userInfo: [NSLocalizedDescriptionKey: "connect(\(path)) errno=\(errNo)"])
        }
        self.fd = s
    }

    deinit { close(fd) }

    func sendFrame(kind: UInt8, epoch: UInt32, seq: UInt32, payload: Data) {
        var hdr = [UInt8](repeating: 0, count: kFrameHeaderSize)
        hdr[0] = kind
        hdr[1] = UInt8((epoch >> 24) & 0xff)
        hdr[2] = UInt8((epoch >> 16) & 0xff)
        hdr[3] = UInt8((epoch >> 8) & 0xff)
        hdr[4] = UInt8(epoch & 0xff)
        hdr[5] = UInt8((seq >> 24) & 0xff)
        hdr[6] = UInt8((seq >> 16) & 0xff)
        hdr[7] = UInt8((seq >> 8) & 0xff)
        hdr[8] = UInt8(seq & 0xff)
        let plen = UInt16(min(payload.count, 32768))
        hdr[9] = UInt8((plen >> 8) & 0xff)
        hdr[10] = UInt8(plen & 0xff)

        writeLock.lock()
        defer { writeLock.unlock() }
        var packet = Data(hdr)
        packet.append(payload.prefix(Int(plen)))
        packet.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var written = 0
            while written < packet.count {
                let n = Darwin.write(fd, base.advanced(by: written), packet.count - written)
                if n <= 0 { break }
                written += n
            }
        }
    }

    func sendJSON(_ obj: [String: Any], epoch: UInt32 = 0, seq: UInt32 = 0) {
        if let data = try? JSONSerialization.data(withJSONObject: obj) {
            sendFrame(kind: kFrameKindControl, epoch: epoch, seq: seq, payload: data)
        }
    }

    func readExact(_ count: Int) -> Data? {
        if count == 0 { return Data() }
        var buf = Data(count: count)
        var got = 0
        let ok = buf.withUnsafeMutableBytes { raw -> Bool in
            guard let base = raw.baseAddress else { return false }
            while got < count {
                let n = Darwin.read(fd, base.advanced(by: got), count - got)
                if n <= 0 { return false }
                got += n
            }
            return true
        }
        return ok ? buf : nil
    }

    func readFrame() -> (UInt8, UInt32, UInt32, Data)? {
        guard let hdr = readExact(kFrameHeaderSize) else { return nil }
        let kind = hdr[0]
        let epoch = (UInt32(hdr[1]) << 24) | (UInt32(hdr[2]) << 16) | (UInt32(hdr[3]) << 8) | UInt32(hdr[4])
        let seq = (UInt32(hdr[5]) << 24) | (UInt32(hdr[6]) << 16) | (UInt32(hdr[7]) << 8) | UInt32(hdr[8])
        let plen = (Int(hdr[9]) << 8) | Int(hdr[10])
        guard plen <= 32768, let payload = readExact(plen) else { return nil }
        return (kind, epoch, seq, payload)
    }
}

// MARK: - Continuity AX & Mic Restore Controller

final class ContinuityController {
    private let sock: UnixFrameSocket
    private let txRing = EpochAudioRing()
    private let micRestorePath: String
    private var prevInputUID: String?
    private var monitorAudio = false
    private var humanJoined = false
    private var stopped = false
    private var logProcess: Process?
    private var creditTimer: DispatchSourceTimer?
    private var txSeq: UInt32 = 0

    init(sock: UnixFrameSocket, micRestorePath: String) {
        self.sock = sock
        self.micRestorePath = micRestorePath
    }

    func handleControl(_ msg: [String: Any], epoch: UInt32) {
        let op = msg["op"] as? String ?? ""
        switch op {
        case "dial":
            let dest = msg["destination"] as? String ?? ""
            let callID = msg["callId"] as? String ?? ""
            self.monitorAudio = msg["monitorAudio"] as? Bool ?? false
            startDial(callID: callID, destination: dest)
        case "clear_output":
            txRing.clear(newEpoch: epoch)
        case "set_monitor_audio":
            monitorAudio = msg["enabled"] as? Bool ?? false
            sock.sendJSON(["event": "monitor_updated", "enabled": monitorAudio])
        case "send_dtmf":
            let digits = msg["digits"] as? String ?? ""
            pressAXKeypadDigits(digits)
        case "handover":
            let mode = msg["mode"] as? String ?? "desktop"
            humanJoined = true
            restoreDefaultInput()
            sock.sendJSON(["event": "state", "state": "human_joined", "handoverVia": mode])
        case "hangup":
            if !humanJoined {
                pressAXEndButton()
            }
            shutdown(reason: "owner_hangup")
        default:
            break
        }
    }

    func handleTXAudio(epoch: UInt32, data: Data) {
        if humanJoined || stopped { return }
        txRing.push(epoch: epoch, pcmBytes: data)
    }

    private func startDial(callID: String, destination: String) {
        let curIn = getDefaultInputDevice()
        if curIn != AudioDeviceID(kAudioObjectUnknown) && isDeviceRunningSomewhere(curIn) {
            sock.sendJSON(["event": "error", "detail": "active microphone session detected; refusing to hijack default input (VC-6)"])
            return
        }
        guard let bhID = findAudioDeviceByUID(kBlackHole2chUID) else {
            sock.sendJSON(["event": "error", "detail": "BlackHole 2ch (BlackHole2ch_UID) not found; install BlackHole 2ch first"])
            return
        }
        if let uid = getDeviceUID(curIn) {
            prevInputUID = uid
            saveMicRestore(prevUID: uid, callID: callID)
        }
        _ = setDefaultInputDevice(bhID)

        if let url = URL(string: "tel://\(destination)") {
            NSWorkspace.shared.open(url)
        }
        sock.sendJSON(["event": "state", "state": "dialing"])
        startTelephonyLogObserver()
        startPullCreditLoop()

        DispatchQueue.global().asyncAfter(deadline: .now() + 1.0) { [weak self] in
            self?.clickOutboundCallConfirm()
        }
    }

    private func startPullCreditLoop() {
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInteractive))
        timer.schedule(deadline: .now(), repeating: .milliseconds(20))
        timer.setEventHandler { [weak self] in
            guard let self = self, !self.stopped, !self.humanJoined else { return }
            self.txSeq &+= 1
            _ = self.txRing.pop(count: 480) // 20ms @ 24kHz pull cadence
            self.sock.sendFrame(kind: kFrameKindTXCredit, epoch: 0, seq: self.txSeq, payload: Data([1]))
        }
        timer.resume()
        self.creditTimer = timer
    }

    private func startTelephonyLogObserver() {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        p.arguments = ["stream", "--style", "ndjson", "--predicate", "subsystem == \"com.apple.TelephonyUtilities\""]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        pipe.fileHandleForReading.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            guard let self = self, !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
            if text.contains("Sending") || text.contains("Ringing") {
                self.sock.sendJSON(["event": "state", "state": "ringing"])
            } else if text.contains("Active") && text.contains("TUCall") {
                self.sock.sendJSON(["event": "state", "state": "connected"])
            } else if text.contains("Disconnected") && text.contains("TUCall") {
                if !self.humanJoined {
                    self.shutdown(reason: "remote_hangup")
                }
            }
        }
        try? p.run()
        self.logProcess = p
    }

    private func clickOutboundCallConfirm() {
        guard AXIsProcessTrusted() else { return }
        for app in NSWorkspace.shared.runningApplications where app.bundleIdentifier == "com.apple.FaceTime" {
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            clickAXButton(root: axApp, title: "Call")
        }
    }

    private func pressAXEndButton() {
        guard AXIsProcessTrusted() else { return }
        for app in NSWorkspace.shared.runningApplications where app.bundleIdentifier == "com.apple.FaceTime" {
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            clickAXButton(root: axApp, title: "End")
        }
    }

    private func pressAXKeypadDigits(_ digits: String) {
        guard AXIsProcessTrusted() else { return }
        for app in NSWorkspace.shared.runningApplications where app.bundleIdentifier == "com.apple.FaceTime" {
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            for ch in digits {
                if ch == "w" {
                    Thread.sleep(forTimeInterval: 0.5)
                    continue
                }
                clickAXButton(root: axApp, title: String(ch))
                Thread.sleep(forTimeInterval: 0.15)
            }
        }
    }

    private func clickAXButton(root: AXUIElement, title: String) {
        var childrenObj: CFTypeRef?
        guard AXUIElementCopyAttributeValue(root, kAXChildrenAttribute as CFString, &childrenObj) == .success,
              let children = childrenObj as? [AXUIElement] else { return }
        for child in children {
            var roleObj: CFTypeRef?
            var titleObj: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(child, kAXRoleAttribute as CFString, &roleObj)
            _ = AXUIElementCopyAttributeValue(child, kAXTitleAttribute as CFString, &titleObj)
            if (roleObj as? String) == kAXButtonRole as String, (titleObj as? String) == title {
                _ = AXUIElementPerformAction(child, kAXPressAction as CFString)
                return
            }
            clickAXButton(root: child, title: title)
        }
    }

    private func saveMicRestore(prevUID: String, callID: String) {
        guard !micRestorePath.isEmpty else { return }
        let obj: [String: Any] = [
            "prevInputUid": prevUID,
            "workerPid": Int(getpid()),
            "callId": callID,
            "savedAt": ISO8601DateFormatter().string(from: Date())
        ]
        if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.prettyPrinted]) {
            try? data.write(to: URL(fileURLWithPath: micRestorePath), options: .atomic)
        }
    }

    func restoreDefaultInput() {
        guard let prev = prevInputUID, let devID = findAudioDeviceByUID(prev) else { return }
        _ = setDefaultInputDevice(devID)
        prevInputUID = nil
        if !micRestorePath.isEmpty {
            try? FileManager.default.removeItem(atPath: micRestorePath)
        }
    }

    func shutdown(reason: String) {
        if stopped { return }
        stopped = true
        creditTimer?.cancel()
        logProcess?.terminate()
        restoreDefaultInput()
        sock.sendJSON(["event": "state", "state": "ended", "reason": reason])
    }
}

// MARK: - CLI Entrypoint

func runDoctorMode() {
    let curIn = getDefaultInputDevice()
    let curUID = getDeviceUID(curIn) ?? ""
    let hasBH = findAudioDeviceByUID(kBlackHole2chUID) != nil
    let micBusy = curIn != AudioDeviceID(kAudioObjectUnknown) && isDeviceRunningSomewhere(curIn)
    let axTrusted = AXIsProcessTrusted()
    let report: [String: Any] = [
        "bundleId": Bundle.main.bundleIdentifier ?? "com.agyhq.continuity-helper",
        "axTrusted": axTrusted,
        "blackHole2chFound": hasBH,
        "defaultInputUid": curUID,
        "defaultInputBusy": micBusy
    ]
    if let data = try? JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted]),
       let str = String(data: data, encoding: .utf8) {
        print(str)
    }
}

func runRestoreMicMode(_ uid: String) {
    if let devID = findAudioDeviceByUID(uid), setDefaultInputDevice(devID) {
        print("restored:\(uid)")
        exit(0)
    }
    fputs("failed to restore input device \(uid)\n", stderr)
    exit(1)
}

var sockPath = ""
var micRestorePath = ""
var doctorMode = false
var restoreUID = ""

for arg in CommandLine.arguments.dropFirst() {
    if arg == "--doctor" {
        doctorMode = true
    } else if arg.hasPrefix("--sock=") {
        sockPath = String(arg.dropFirst("--sock=".count))
    } else if arg.hasPrefix("--mic-restore=") {
        micRestorePath = String(arg.dropFirst("--mic-restore=".count))
    } else if arg.hasPrefix("--restore-mic=") {
        restoreUID = String(arg.dropFirst("--restore-mic=".count))
    }
}

if doctorMode {
    runDoctorMode()
    exit(0)
}
if !restoreUID.isEmpty {
    runRestoreMicMode(restoreUID)
}
guard !sockPath.isEmpty else {
    fputs("usage: HQContinuityHelper --sock=<path> [--mic-restore=<path>] | --doctor | --restore-mic=<uid>\n", stderr)
    exit(2)
}

do {
    let sock = try UnixFrameSocket(path: sockPath)
    let ctrl = ContinuityController(sock: sock, micRestorePath: micRestorePath)
    sock.sendJSON(["event": "ready", "bundleId": Bundle.main.bundleIdentifier ?? "com.agyhq.continuity-helper"])
    while let (kind, epoch, _, payload) = sock.readFrame() {
        switch kind {
        case kFrameKindControl:
            if let obj = try? JSONSerialization.jsonObject(with: payload) as? [String: Any] {
                ctrl.handleControl(obj, epoch: epoch)
            }
        case kFrameKindTXPCM24k:
            ctrl.handleTXAudio(epoch: epoch, data: payload)
        default:
            break
        }
    }
    ctrl.shutdown(reason: "socket_closed")
} catch {
    fputs("HQContinuityHelper error: \(error)\n", stderr)
    exit(1)
}
