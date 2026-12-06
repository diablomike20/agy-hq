import Foundation
import CoreAudio
import AudioToolbox
import ApplicationServices
import AppKit
import Darwin

// HQContinuityHelper — Bundle-scoped macOS Continuity + BlackHole 2ch full-duplex audio leaf
// for agy-hq RFC-0034. Launched via LaunchServices (`open -n -a`) so TCC System Audio
// Capture & Accessibility grants bind strictly to com.agyhq.continuity-helper.

let kFrameHeaderSize = 11
let kFrameKindControl: UInt8 = 1
let kFrameKindRXPCM16k: UInt8 = 2
let kFrameKindTXPCM24k: UInt8 = 3
let kFrameKindTXCredit: UInt8 = 4
let kBlackHole2chUID = "BlackHole2ch_UID"
let kContinuityBundleIDs = ["com.apple.mobilephone", "com.apple.FaceTime", "com.apple.notificationcenterui"]

// MARK: - CoreAudio Helpers

func getCFStringProperty(_ objectID: AudioObjectID, _ selector: AudioObjectPropertySelector) -> String? {
    var addr = AudioObjectPropertyAddress(
        mSelector: selector,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var ref: Unmanaged<CFString>?
    var size = UInt32(MemoryLayout<Unmanaged<CFString>?>.size)
    let status = AudioObjectGetPropertyData(objectID, &addr, 0, nil, &size, &ref)
    guard status == noErr, let unwrapped = ref else { return nil }
    return unwrapped.takeRetainedValue() as String
}

func getDeviceUID(_ deviceID: AudioDeviceID) -> String? {
    return getCFStringProperty(deviceID, kAudioDevicePropertyDeviceUID)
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

func getDefaultOutputDevice() -> AudioDeviceID {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioHardwarePropertyDefaultOutputDevice,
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

func getDeviceNominalSampleRate(_ deviceID: AudioDeviceID) -> Double {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioDevicePropertyNominalSampleRate,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var rate: Double = 48000.0
    var size = UInt32(MemoryLayout<Double>.size)
    _ = AudioObjectGetPropertyData(deviceID, &addr, 0, nil, &size, &rate)
    return rate > 0 ? rate : 48000.0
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

func processPathForPID(_ pid: pid_t) -> String {
    var buf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let ret = proc_pidpath(pid, &buf, UInt32(buf.count))
    if ret <= 0 { return "" }
    return String(cString: buf)
}

func findContinuityAudioProcessObjects() -> [AudioObjectID] {
    var addr = AudioObjectPropertyAddress(
        mSelector: kAudioHardwarePropertyProcessObjectList,
        mScope: kAudioObjectPropertyScopeGlobal,
        mElement: kAudioObjectPropertyElementMain
    )
    var size: UInt32 = 0
    guard AudioObjectGetPropertyDataSize(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size) == noErr,
          size > 0 else { return [] }
    let count = Int(size) / MemoryLayout<AudioObjectID>.size
    var objs = [AudioObjectID](repeating: 0, count: count)
    guard AudioObjectGetPropertyData(AudioObjectID(kAudioObjectSystemObject), &addr, 0, nil, &size, &objs) == noErr else {
        return []
    }

    var preferred: [AudioObjectID] = []
    var fallback: [AudioObjectID] = []
    for obj in objs {
        var pidAddr = AudioObjectPropertyAddress(
            mSelector: kAudioProcessPropertyPID,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var pid: pid_t = 0
        var pidSize = UInt32(MemoryLayout<pid_t>.size)
        if AudioObjectGetPropertyData(obj, &pidAddr, 0, nil, &pidSize, &pid) == noErr && pid > 0 {
            let path = processPathForPID(pid).lowercased()
            if path.hasSuffix("/avconferenced") || path.contains("avconferenced") {
                preferred.append(obj)
                continue
            }
        }
        if let rawBid = getCFStringProperty(obj, kAudioProcessPropertyBundleID) {
            let bid = rawBid.lowercased()
            if bid.contains("avconferenced") {
                preferred.append(obj)
            } else if bid == "com.apple.mobilephone" || bid == "com.apple.facetime" {
                fallback.append(obj)
            }
        }
    }
    return preferred.isEmpty ? fallback : preferred
}

// MARK: - Epoch Audio Ring Buffer (TX 24kHz Int16 -> Any Output Rate Float32)

final class EpochAudioRing {
    private let lock = NSLock()
    private var activeEpoch: UInt32 = 0
    private var samples: [Int16] = []
    private let maxSamples = 24000 // 1.0s smooth burst ceiling
    private let prebufferSamples = 2400 // 100ms playout jitter pre-buffer prevents choppy/robotic gaps
    private var playing = false
    private var fracPos: Double = 0.0
    private var consumedSinceCredit: Int = 0

    func push(epoch: UInt32, pcmBytes: Data) {
        lock.lock()
        defer { lock.unlock() }
        if epoch < activeEpoch { return }
        if epoch > activeEpoch {
            activeEpoch = epoch
            samples.removeAll(keepingCapacity: true)
            fracPos = 0.0
            playing = false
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
            fracPos = 0.0
        }
    }

    func clear(newEpoch: UInt32) {
        lock.lock()
        activeEpoch = max(activeEpoch, newEpoch)
        samples.removeAll(keepingCapacity: true)
        fracPos = 0.0
        playing = false
        lock.unlock()
    }

    // Pulls `outFrames` mono Float32 samples resampled from 24kHz -> `outRate` Hz
    // with 100ms jitter pre-buffering and Catmull-Rom cubic interpolation for natural speech.
    func pullResampled(outFrames: Int, outRate: Double) -> ([Float], Int) {
        lock.lock()
        defer { lock.unlock() }
        var out = [Float](repeating: 0.0, count: outFrames)
        let step = 24000.0 / max(outRate, 8000.0)
        let expectedSrc = Int(Double(outFrames) * step)

        if !playing && samples.count >= prebufferSamples {
            playing = true
        }
        if playing {
            if samples.count < 4 {
                playing = false
            } else {
                var pos = fracPos
                var i = 0
                while i < outFrames {
                    let idx = Int(pos)
                    if idx + 2 >= samples.count {
                        playing = false
                        break
                    }
                    let t = Float(pos - Double(idx))
                    let p0 = Float(samples[max(0, idx - 1)]) / 32768.0
                    let p1 = Float(samples[idx]) / 32768.0
                    let p2 = Float(samples[idx + 1]) / 32768.0
                    let p3 = Float(samples[min(samples.count - 1, idx + 2)]) / 32768.0
                    // Catmull-Rom cubic interpolation avoids linear-interpolation aliasing artifacts.
                    let t2 = t * t
                    let t3 = t2 * t
                    let v = 0.5 * ((2.0 * p1) +
                        (-p0 + p2) * t +
                        (2.0 * p0 - 5.0 * p1 + 4.0 * p2 - p3) * t2 +
                        (-p0 + 3.0 * p1 - 3.0 * p2 + p3) * t3)
                    out[i] = max(-1.0, min(1.0, v))
                    pos += step
                    i += 1
                }
                let drop = min(Int(pos), samples.count)
                if drop > 0 {
                    samples.removeFirst(drop)
                    fracPos = pos - Double(drop)
                } else {
                    fracPos = pos
                }
            }
        }

        consumedSinceCredit += max(expectedSrc, 1)
        let credits = consumedSinceCredit / 480 // 480 samples = 20ms @ 24kHz
        consumedSinceCredit %= 480
        return (out, credits)
    }
}

// MARK: - Software "Listen In" Speaker Monitor Engine

final class MonitorSpeakerEngine {
    private let lock = NSLock()
    private var ring: [Float] = []
    private let maxSamples = 48000 / 4
    private var devID: AudioDeviceID = AudioDeviceID(kAudioObjectUnknown)
    private var ioProcID: AudioDeviceIOProcID?
    private var running = false
    private var outRate: Double = 48000.0

    func setEnabled(_ enabled: Bool) {
        if enabled { start() } else { stop() }
    }

    func pushMono(_ samples: [Float], srcRate: Double) {
        lock.lock()
        defer { lock.unlock() }
        if !running { return }
        let ratio = outRate / max(srcRate, 8000.0)
        if abs(ratio - 1.0) < 0.01 {
            ring.append(contentsOf: samples)
        } else {
            let outCount = max(1, Int(Double(samples.count) * ratio))
            for i in 0..<outCount {
                let srcIdx = min(samples.count - 1, Int(Double(i) / ratio))
                ring.append(samples[srcIdx])
            }
        }
        if ring.count > maxSamples {
            ring.removeFirst(ring.count - maxSamples)
        }
    }

    private func start() {
        lock.lock()
        if running { lock.unlock(); return }
        let outDev = getDefaultOutputDevice()
        guard outDev != AudioDeviceID(kAudioObjectUnknown) else { lock.unlock(); return }
        // Never monitor onto BlackHole itself.
        if getDeviceUID(outDev) == kBlackHole2chUID { lock.unlock(); return }
        self.devID = outDev
        self.outRate = getDeviceNominalSampleRate(outDev)
        self.ring.removeAll(keepingCapacity: true)
        lock.unlock()

        var procID: AudioDeviceIOProcID?
        let status = AudioDeviceCreateIOProcIDWithBlock(&procID, outDev, nil) { [weak self] _, _, _, outOutputData, _ in
            guard let self = self else { return }
            let abl = UnsafeMutableAudioBufferListPointer(outOutputData)
            guard let first = abl.first, first.mDataByteSize > 0 else { return }
            let chCount = max(Int(first.mNumberChannels), 1)
            let frameCount = Int(first.mDataByteSize) / (MemoryLayout<Float>.size * chCount)
            var mono = [Float](repeating: 0.0, count: frameCount)
            self.lock.lock()
            let take = min(frameCount, self.ring.count)
            if take > 0 {
                for i in 0..<take { mono[i] = self.ring[i] }
                self.ring.removeFirst(take)
            }
            self.lock.unlock()
            for buf in abl {
                guard let mData = buf.mData else { continue }
                let ptr = mData.assumingMemoryBound(to: Float.self)
                let bCh = max(Int(buf.mNumberChannels), 1)
                let frames = Int(buf.mDataByteSize) / (MemoryLayout<Float>.size * bCh)
                let lim = min(frames, frameCount)
                for f in 0..<lim {
                    let v = mono[f] * 0.85
                    for c in 0..<bCh { ptr[f * bCh + c] = v }
                }
            }
        }
        guard status == noErr, let validProc = procID else { return }
        if AudioDeviceStart(outDev, validProc) == noErr {
            lock.lock()
            self.ioProcID = validProc
            self.running = true
            lock.unlock()
        } else {
            _ = AudioDeviceDestroyIOProcID(outDev, validProc)
        }
    }

    func stop() {
        lock.lock()
        let wasRunning = running
        let proc = ioProcID
        let dev = devID
        running = false
        ioProcID = nil
        ring.removeAll(keepingCapacity: false)
        lock.unlock()
        if wasRunning, let p = proc, dev != AudioDeviceID(kAudioObjectUnknown) {
            _ = AudioDeviceStop(dev, p)
            _ = AudioDeviceDestroyIOProcID(dev, p)
        }
    }
}

// MARK: - CoreAudio TX Engine (24kHz EpochRing -> BlackHole 2ch)

final class BlackHoleTXEngine {
    private let devID: AudioDeviceID
    private let txRing: EpochAudioRing
    private let monitor: MonitorSpeakerEngine
    private let onCredits: (Int) -> Void
    private var ioProcID: AudioDeviceIOProcID?
    private let outRate: Double

    init(devID: AudioDeviceID, txRing: EpochAudioRing, monitor: MonitorSpeakerEngine, onCredits: @escaping (Int) -> Void) {
        self.devID = devID
        self.txRing = txRing
        self.monitor = monitor
        self.onCredits = onCredits
        self.outRate = getDeviceNominalSampleRate(devID)
    }

    func start() -> Bool {
        var procID: AudioDeviceIOProcID?
        let status = AudioDeviceCreateIOProcIDWithBlock(&procID, devID, nil) { [weak self] _, _, _, outOutputData, _ in
            guard let self = self else { return }
            let abl = UnsafeMutableAudioBufferListPointer(outOutputData)
            guard let first = abl.first, first.mDataByteSize > 0 else { return }
            let firstCh = max(Int(first.mNumberChannels), 1)
            let frameCount = Int(first.mDataByteSize) / (MemoryLayout<Float>.size * firstCh)
            let (mono, credits) = self.txRing.pullResampled(outFrames: frameCount, outRate: self.outRate)
            for buf in abl {
                guard let mData = buf.mData else { continue }
                let ptr = mData.assumingMemoryBound(to: Float.self)
                let bCh = max(Int(buf.mNumberChannels), 1)
                let frames = Int(buf.mDataByteSize) / (MemoryLayout<Float>.size * bCh)
                let lim = min(frames, mono.count)
                for f in 0..<lim {
                    let v = mono[f]
                    for c in 0..<bCh { ptr[f * bCh + c] = v }
                }
            }
            self.monitor.pushMono(mono, srcRate: self.outRate)
            if credits > 0 {
                self.onCredits(credits)
            }
        }
        guard status == noErr, let validProc = procID else { return false }
        if AudioDeviceStart(devID, validProc) != noErr {
            _ = AudioDeviceDestroyIOProcID(devID, validProc)
            return false
        }
        self.ioProcID = validProc
        return true
    }

    func stop() {
        guard let proc = ioProcID else { return }
        ioProcID = nil
        _ = AudioDeviceStop(devID, proc)
        _ = AudioDeviceDestroyIOProcID(devID, proc)
    }
}

// MARK: - CoreAudio ProcessTap RX Engine (avconferenced -> 16kHz s16le PCM)

@available(macOS 14.2, *)
final class ProcessTapRXEngine {
    private let onPCM16k: (Data) -> Void
    private let monitor: MonitorSpeakerEngine
    private var tapID: AudioObjectID = AudioObjectID(kAudioObjectUnknown)
    private var aggDevID: AudioDeviceID = AudioDeviceID(kAudioObjectUnknown)
    private var ioProcID: AudioDeviceIOProcID?
    private var tapRate: Double = 48000.0
    private var phase: Double = 0.0
    private var pcmAccum = Data()
    private let accumLock = NSLock()
    private(set) var attached = false

    init(monitor: MonitorSpeakerEngine, onPCM16k: @escaping (Data) -> Void) {
        self.monitor = monitor
        self.onPCM16k = onPCM16k
    }

    func tryAttach(processes: [AudioObjectID]) -> Bool {
        if attached || processes.isEmpty { return attached }
        let desc = CATapDescription(stereoMixdownOfProcesses: processes)
        desc.name = "HQContinuityRXTap"
        desc.isPrivate = true
        desc.muteBehavior = .mutedWhenTapped

        var newTapID = AudioObjectID(kAudioObjectUnknown)
        let tapStatus = AudioHardwareCreateProcessTap(desc, &newTapID)
        guard tapStatus == noErr, newTapID != AudioObjectID(kAudioObjectUnknown) else {
            return false
        }

        // Read tap UID & dynamic AudioStreamBasicDescription format.
        guard let tapUID = getCFStringProperty(newTapID, kAudioTapPropertyUID), !tapUID.isEmpty else {
            _ = AudioHardwareDestroyProcessTap(newTapID)
            return false
        }

        var fmtAddr = AudioObjectPropertyAddress(
            mSelector: kAudioTapPropertyFormat,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var asbd = AudioStreamBasicDescription()
        var fmtSize = UInt32(MemoryLayout<AudioStreamBasicDescription>.size)
        if AudioObjectGetPropertyData(newTapID, &fmtAddr, 0, nil, &fmtSize, &asbd) == noErr && asbd.mSampleRate > 0 {
            self.tapRate = asbd.mSampleRate
        } else {
            self.tapRate = 48000.0
        }

        let aggUID = "com.agyhq.tap-agg.\(UUID().uuidString)"
        let aggDesc: [String: Any] = [
            kAudioAggregateDeviceNameKey as String: "HQContinuityTapAgg",
            kAudioAggregateDeviceUIDKey as String: aggUID,
            kAudioAggregateDeviceIsPrivateKey as String: true,
            kAudioAggregateDeviceTapAutoStartKey as String: true,
            kAudioAggregateDeviceTapListKey as String: [
                [
                    kAudioSubTapUIDKey as String: tapUID,
                    kAudioSubTapDriftCompensationKey as String: true
                ]
            ]
        ]

        var newAggID = AudioDeviceID(kAudioObjectUnknown)
        let aggStatus = AudioHardwareCreateAggregateDevice(aggDesc as CFDictionary, &newAggID)
        guard aggStatus == noErr, newAggID != AudioDeviceID(kAudioObjectUnknown) else {
            _ = AudioHardwareDestroyProcessTap(newTapID)
            return false
        }

        var procID: AudioDeviceIOProcID?
        let ioStatus = AudioDeviceCreateIOProcIDWithBlock(&procID, newAggID, nil) { [weak self] _, inInputData, _, _, _ in
            guard let self = self else { return }
            let abl = UnsafeMutableAudioBufferListPointer(UnsafeMutablePointer(mutating: inInputData))
            guard let first = abl.first, first.mDataByteSize > 0, let firstData = first.mData else { return }

            let firstCh = max(Int(first.mNumberChannels), 1)
            let frameCount = Int(first.mDataByteSize) / (MemoryLayout<Float>.size * firstCh)
            guard frameCount > 0 else { return }

            // Downmix interleaved or planar Float32 buffers to mono.
            var mono = [Float](repeating: 0.0, count: frameCount)
            if abl.count == 1 {
                let ptr = firstData.assumingMemoryBound(to: Float.self)
                let inv = 1.0 / Float(firstCh)
                for f in 0..<frameCount {
                    var sum: Float = 0.0
                    for c in 0..<firstCh { sum += ptr[f * firstCh + c] }
                    mono[f] = sum * inv
                }
            } else {
                let inv = 1.0 / Float(abl.count)
                for buf in abl {
                    guard let mData = buf.mData else { continue }
                    let ptr = mData.assumingMemoryBound(to: Float.self)
                    let lim = min(frameCount, Int(buf.mDataByteSize) / MemoryLayout<Float>.size)
                    for f in 0..<lim { mono[f] += ptr[f] * inv }
                }
            }

            self.monitor.pushMono(mono, srcRate: self.tapRate)

            // Linear resample tapRate -> 16000 Hz Int16 LE.
            let step = self.tapRate / 16000.0
            var chunk = Data()
            chunk.reserveCapacity(frameCount)
            var pos = self.phase
            while Int(pos) + 1 < frameCount {
                let idx = Int(pos)
                let frac = Float(pos - Double(idx))
                let v = max(-1.0, min(1.0, mono[idx] + (mono[idx + 1] - mono[idx]) * frac))
                var s = Int16(v * 32767.0).littleEndian
                withUnsafeBytes(of: &s) { chunk.append(contentsOf: $0) }
                pos += step
            }
            self.phase = pos - Double(frameCount)
            if self.phase < 0 { self.phase = 0 }

            var readyFrames: [Data] = []
            self.accumLock.lock()
            self.pcmAccum.append(chunk)
            while self.pcmAccum.count >= 640 { // 20ms @ 16kHz s16le mono
                readyFrames.append(Data(self.pcmAccum.prefix(640)))
                self.pcmAccum.removeFirst(640)
            }
            self.accumLock.unlock()
            for frame in readyFrames {
                self.onPCM16k(frame)
            }
        }
        guard ioStatus == noErr, let validProc = procID else {
            _ = AudioHardwareDestroyAggregateDevice(newAggID)
            _ = AudioHardwareDestroyProcessTap(newTapID)
            return false
        }
        if AudioDeviceStart(newAggID, validProc) != noErr {
            _ = AudioDeviceDestroyIOProcID(newAggID, validProc)
            _ = AudioHardwareDestroyAggregateDevice(newAggID)
            _ = AudioHardwareDestroyProcessTap(newTapID)
            return false
        }
        self.tapID = newTapID
        self.aggDevID = newAggID
        self.ioProcID = validProc
        self.attached = true
        return true
    }

    func stop() {
        attached = false
        if let proc = ioProcID, aggDevID != AudioDeviceID(kAudioObjectUnknown) {
            _ = AudioDeviceStop(aggDevID, proc)
            _ = AudioDeviceDestroyIOProcID(aggDevID, proc)
            ioProcID = nil
        }
        if aggDevID != AudioDeviceID(kAudioObjectUnknown) {
            _ = AudioHardwareDestroyAggregateDevice(aggDevID)
            aggDevID = AudioDeviceID(kAudioObjectUnknown)
        }
        if tapID != AudioObjectID(kAudioObjectUnknown) {
            _ = AudioHardwareDestroyProcessTap(tapID)
            tapID = AudioObjectID(kAudioObjectUnknown)
        }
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

// MARK: - Continuity AX, CoreAudio & Mic Restore Controller

final class ContinuityController {
    private let sock: UnixFrameSocket
    private let sendQueue = DispatchQueue(label: "com.agyhq.continuity.send", qos: .userInteractive)
    private let txRing = EpochAudioRing()
    private let monitor = MonitorSpeakerEngine()
    private let micRestorePath: String
    private var prevInputUID: String?
    private var txEngine: BlackHoleTXEngine?
    private var rxTapTimer: DispatchSourceTimer?
    private var rxEngineAny: AnyObject?
    private var monitorAudio = false
    private var humanJoined = false
    private var stopped = false
    private var logProcess: Process?
    private var txSeq: UInt32 = 0
    private var rxSeq: UInt32 = 0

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
            monitor.setEnabled(monitorAudio && !humanJoined && !stopped)
            sock.sendJSON(["event": "monitor_updated", "enabled": monitorAudio])
        case "send_dtmf":
            let digits = msg["digits"] as? String ?? ""
            sendQueue.async { [weak self] in
                guard let self = self, !self.stopped, !self.humanJoined else { return }
                let usedAX = self.pressAXKeypadDigits(digits)
                if !usedAX {
                    let pcm = synthesizeDTMF24k(digits)
                    if !pcm.isEmpty {
                        self.txRing.push(epoch: epoch, pcmBytes: pcm)
                    }
                }
                self.sock.sendJSON(["event": "dtmf_sent", "digits": digits, "method": usedAX ? "ax" : "inband"])
            }
        case "handover":
            let mode = msg["mode"] as? String ?? "desktop"
            humanJoined = true
            stopAudioEngines()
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
            sock.sendJSON(["event": "error", "detail": "BlackHole 2ch (BlackHole2ch_UID) not found; run `brew install blackhole-2ch && sudo killall coreaudiod`"])
            return
        }
        if let uid = getDeviceUID(curIn), uid != kBlackHole2chUID {
            prevInputUID = uid
            saveMicRestore(prevUID: uid, callID: callID)
        }
        _ = setDefaultInputDevice(bhID)

        monitor.setEnabled(monitorAudio)

        let tx = BlackHoleTXEngine(devID: bhID, txRing: txRing, monitor: monitor) { [weak self] credits in
            guard let self = self, !self.stopped, !self.humanJoined else { return }
            self.sendQueue.async {
                for _ in 0..<credits {
                    self.txSeq &+= 1
                    self.sock.sendFrame(kind: kFrameKindTXCredit, epoch: 0, seq: self.txSeq, payload: Data([1]))
                }
            }
        }
        if tx.start() {
            self.txEngine = tx
        }

        startProcessTapAttachLoop()

        if let url = URL(string: "tel://\(destination)") {
            NSWorkspace.shared.open(url)
        }
        sock.sendJSON(["event": "state", "state": "dialing"])
        startTelephonyLogObserver()

        // Click outbound Call confirmation dialog on macOS Phone / FaceTime / Notification Center.
        for delay in [0.9, 1.8, 2.8] {
            DispatchQueue.global().asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self = self, !self.stopped else { return }
                self.clickOutboundCallConfirm()
            }
        }
    }

    private func startProcessTapAttachLoop() {
        if #available(macOS 14.2, *) {
            let rx = ProcessTapRXEngine(monitor: monitor) { [weak self] pcm16k in
                guard let self = self, !self.stopped, !self.humanJoined else { return }
                self.sendQueue.async {
                    self.rxSeq &+= 1
                    self.sock.sendFrame(kind: kFrameKindRXPCM16k, epoch: 0, seq: self.rxSeq, payload: pcm16k)
                }
            }
            self.rxEngineAny = rx
            let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
            var attempts = 0
            timer.schedule(deadline: .now() + .milliseconds(300), repeating: .milliseconds(350))
            timer.setEventHandler { [weak self, weak rx] in
                guard let self = self, let rx = rx, !self.stopped, !self.humanJoined else { return }
                if rx.attached {
                    self.rxTapTimer?.cancel()
                    self.rxTapTimer = nil
                    return
                }
                attempts += 1
                let procs = findContinuityAudioProcessObjects()
                if !procs.isEmpty {
                    if rx.tryAttach(processes: procs) {
                        self.rxTapTimer?.cancel()
                        self.rxTapTimer = nil
                    } else if attempts == 6 {
                        self.sock.sendJSON(["event": "warning", "detail": "ProcessTap blocked — grant System Audio Recording Only to HQContinuityHelper.app"])
                    }
                }
            }
            timer.resume()
            self.rxTapTimer = timer
        }
    }

    private var dialStartedAt: Date = Date()

    private func startTelephonyLogObserver() {
        self.dialStartedAt = Date()
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/log")
        p.arguments = [
            "stream", "--style", "compact",
            "--predicate", "subsystem == \"com.apple.calls.callservicesd\" OR subsystem == \"com.apple.TelephonyUtilities\""
        ]
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = FileHandle.nullDevice
        pipe.fileHandleForReading.readabilityHandler = { [weak self] fh in
            let data = fh.availableData
            guard let self = self, !data.isEmpty, let text = String(data: data, encoding: .utf8) else { return }
            let lower = text.lowercased()
            if lower.contains("sending") || lower.contains("ringing") || lower.contains("dialing") {
                self.sock.sendJSON(["event": "state", "state": "ringing"])
            }
            if lower.contains("active") && (lower.contains("tucall") || lower.contains("callstate") || lower.contains("connected")) {
                self.sock.sendJSON(["event": "state", "state": "connected"])
            }
            // macOS 26 callservicesd emits exact "All calls ended." and "Session ended with reason"
            // when the active Continuity call disconnects (never match routine XPC transaction counts).
            if Date().timeIntervalSince(self.dialStartedAt) >= 4.0 &&
                (lower.contains("all calls ended") ||
                 lower.contains("session ended with reason") ||
                 (lower.contains("disconnected") && lower.contains("tucall"))) {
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
        for app in NSWorkspace.shared.runningApplications {
            guard let bid = app.bundleIdentifier, kContinuityBundleIDs.contains(bid) else { continue }
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            if clickAXButton(root: axApp, title: "Call") {
                return
            }
        }
    }

    private func pressAXEndButton() {
        guard AXIsProcessTrusted() else { return }
        for app in NSWorkspace.shared.runningApplications {
            guard let bid = app.bundleIdentifier, kContinuityBundleIDs.contains(bid) else { continue }
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            if clickAXButton(root: axApp, title: "End") || clickAXButton(root: axApp, title: "Leave") {
                return
            }
        }
    }

    @discardableResult
    private func pressAXKeypadDigits(_ digits: String) -> Bool {
        guard AXIsProcessTrusted() else { return false }
        let cleanDigits = digits.filter { $0 != "w" && $0 != "W" }
        guard !cleanDigits.isEmpty else { return true }
        for app in NSWorkspace.shared.runningApplications {
            guard let bid = app.bundleIdentifier, kContinuityBundleIDs.contains(bid) else { continue }
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            // Expand the Keypad panel if it is currently collapsed.
            if clickAXButton(root: axApp, title: "Keypad") {
                Thread.sleep(forTimeInterval: 0.25)
            }
            var pressedCount = 0
            for ch in digits {
                if ch == "w" || ch == "W" {
                    Thread.sleep(forTimeInterval: 0.5)
                    continue
                }
                if clickAXKeypadDigit(root: axApp, digit: String(ch)) {
                    pressedCount += 1
                    Thread.sleep(forTimeInterval: 0.18)
                }
            }
            if pressedCount == cleanDigits.count {
                return true
            }
        }
        return false
    }

    @discardableResult
    private func clickAXKeypadDigit(root: AXUIElement, digit: String) -> Bool {
        var childrenObj: CFTypeRef?
        guard AXUIElementCopyAttributeValue(root, kAXChildrenAttribute as CFString, &childrenObj) == .success,
              let children = childrenObj as? [AXUIElement] else { return false }
        for child in children {
            var roleObj: CFTypeRef?
            var titleObj: CFTypeRef?
            var descObj: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(child, kAXRoleAttribute as CFString, &roleObj)
            _ = AXUIElementCopyAttributeValue(child, kAXTitleAttribute as CFString, &titleObj)
            _ = AXUIElementCopyAttributeValue(child, kAXDescriptionAttribute as CFString, &descObj)
            if (roleObj as? String) == kAXButtonRole as String {
                let t = ((titleObj as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                let d = ((descObj as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if t == digit || d == digit ||
                    t.hasPrefix(digit + " ") || d.hasPrefix(digit + " ") ||
                    t.hasPrefix(digit + "\n") || d.hasPrefix(digit + "\n") ||
                    d.hasPrefix(digit + ",") {
                    _ = AXUIElementPerformAction(child, kAXPressAction as CFString)
                    return true
                }
            }
            if clickAXKeypadDigit(root: child, digit: digit) {
                return true
            }
        }
        return false
    }

    @discardableResult
    private func clickAXButton(root: AXUIElement, title: String) -> Bool {
        var childrenObj: CFTypeRef?
        guard AXUIElementCopyAttributeValue(root, kAXChildrenAttribute as CFString, &childrenObj) == .success,
              let children = childrenObj as? [AXUIElement] else { return false }
        for child in children {
            var roleObj: CFTypeRef?
            var titleObj: CFTypeRef?
            var descObj: CFTypeRef?
            _ = AXUIElementCopyAttributeValue(child, kAXRoleAttribute as CFString, &roleObj)
            _ = AXUIElementCopyAttributeValue(child, kAXTitleAttribute as CFString, &titleObj)
            _ = AXUIElementCopyAttributeValue(child, kAXDescriptionAttribute as CFString, &descObj)
            if (roleObj as? String) == kAXButtonRole as String {
                let t = (titleObj as? String) ?? ""
                let d = (descObj as? String) ?? ""
                if t == title || d == title {
                    _ = AXUIElementPerformAction(child, kAXPressAction as CFString)
                    return true
                }
            }
            if clickAXButton(root: child, title: title) {
                return true
            }
        }
        return false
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

    private func stopAudioEngines() {
        rxTapTimer?.cancel()
        rxTapTimer = nil
        if #available(macOS 14.2, *), let rx = rxEngineAny as? ProcessTapRXEngine {
            rx.stop()
        }
        rxEngineAny = nil
        txEngine?.stop()
        txEngine = nil
        monitor.stop()
    }

    func shutdown(reason: String) {
        if stopped { return }
        stopped = true
        stopAudioEngines()
        logProcess?.terminate()
        restoreDefaultInput()
        sock.sendJSON(["event": "state", "state": "ended", "reason": reason])
    }
}

// MARK: - In-Band ITU-T Q.23 DTMF Synthesizer (24kHz s16le mono)

func dtmfFrequencies(for ch: Character) -> (Double, Double)? {
    let rowFreqs: [Double] = [697.0, 770.0, 852.0, 941.0]
    let colFreqs: [Double] = [1209.0, 1336.0, 1477.0, 1633.0]
    let grid: [[Character]] = [
        ["1", "2", "3", "A"],
        ["4", "5", "6", "B"],
        ["7", "8", "9", "C"],
        ["*", "0", "#", "D"]
    ]
    let upper = Character(String(ch).uppercased())
    for r in 0..<4 {
        for c in 0..<4 {
            if grid[r][c] == upper {
                return (rowFreqs[r], colFreqs[c])
            }
        }
    }
    return nil
}

// Synthesizes crisp ITU-T Q.23 dual-tone DTMF @ 24kHz s16le mono (50ms lead-in +
// 180ms tone with 5ms cosine ramp + 120ms inter-digit silence; 500ms for 'w').
// Total per digit (350ms = 8400 samples) safely clears EpochAudioRing's 100ms pre-buffer.
func synthesizeDTMF24k(_ digits: String) -> Data {
    let sampleRate = 24000.0
    let leadSamples = 1200   // 50ms
    let toneSamples = 4320   // 180ms (rock-solid across AMR-WB / VoLTE / PSTN IVRs)
    let gapSamples = 2880    // 120ms
    let pauseSamples = 12000 // 500ms
    let rampSamples = 120    // 5ms cosine ramp

    var out = Data(count: leadSamples * 2)
    for ch in digits {
        if ch == "w" || ch == "W" || ch == "," {
            out.append(Data(count: pauseSamples * 2))
            continue
        }
        guard let (f1, f2) = dtmfFrequencies(for: ch) else { continue }
        var chunk = Data(capacity: (toneSamples + gapSamples) * 2)
        for n in 0..<toneSamples {
            let t = Double(n) / sampleRate
            var env = 1.0
            if n < rampSamples {
                env = 0.5 * (1.0 - cos(Double.pi * Double(n) / Double(rampSamples)))
            } else if n >= toneSamples - rampSamples {
                let rem = toneSamples - 1 - n
                env = 0.5 * (1.0 - cos(Double.pi * Double(rem) / Double(rampSamples)))
            }
            // ITU-T Q.23 twist (~2 dB high-group boost), ~-5 dBFS below clipping.
            let v = (0.30 * sin(2.0 * Double.pi * f1 * t) + 0.38 * sin(2.0 * Double.pi * f2 * t)) * env
            var s = Int16(max(-32767.0, min(32767.0, round(v * 32767.0)))).littleEndian
            withUnsafeBytes(of: &s) { chunk.append(contentsOf: $0) }
        }
        chunk.append(Data(count: gapSamples * 2))
        out.append(chunk)
    }
    return out
}

// MARK: - CLI Entrypoint

func probeAudioCapturePermission() -> Bool {
    if #available(macOS 14.2, *) {
        let desc = CATapDescription(stereoGlobalTapButExcludeProcesses: [])
        desc.name = "HQDoctorProbe"
        desc.isPrivate = true
        var tapID = AudioObjectID(kAudioObjectUnknown)
        let st = AudioHardwareCreateProcessTap(desc, &tapID)
        if st == noErr && tapID != AudioObjectID(kAudioObjectUnknown) {
            _ = AudioHardwareDestroyProcessTap(tapID)
            return true
        }
        return false
    }
    return false
}

func runDoctorMode(outPath: String) {
    let curIn = getDefaultInputDevice()
    let curUID = getDeviceUID(curIn) ?? ""
    let hasBH = findAudioDeviceByUID(kBlackHole2chUID) != nil
    let micBusy = curIn != AudioDeviceID(kAudioObjectUnknown) && isDeviceRunningSomewhere(curIn)
    let axTrusted = AXIsProcessTrusted()
    let audioCaptureOK = probeAudioCapturePermission()
    let report: [String: Any] = [
        "bundleId": Bundle.main.bundleIdentifier ?? "com.agyhq.continuity-helper",
        "axTrusted": axTrusted,
        "audioCaptureGranted": audioCaptureOK,
        "blackHole2chFound": hasBH,
        "defaultInputUid": curUID,
        "defaultInputBusy": micBusy
    ]
    if let data = try? JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted]) {
        if !outPath.isEmpty {
            try? data.write(to: URL(fileURLWithPath: outPath), options: .atomic)
        } else if let str = String(data: data, encoding: .utf8) {
            print(str)
        }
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
var doctorOutPath = ""
var restoreUID = ""

for arg in CommandLine.arguments.dropFirst() {
    if arg == "--doctor" {
        doctorMode = true
    } else if arg.hasPrefix("--doctor-out=") {
        doctorOutPath = String(arg.dropFirst("--doctor-out=".count))
    } else if arg.hasPrefix("--sock=") {
        sockPath = String(arg.dropFirst("--sock=".count))
    } else if arg.hasPrefix("--mic-restore=") {
        micRestorePath = String(arg.dropFirst("--mic-restore=".count))
    } else if arg.hasPrefix("--restore-mic=") {
        restoreUID = String(arg.dropFirst("--restore-mic=".count))
    }
}

if doctorMode {
    runDoctorMode(outPath: doctorOutPath)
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
