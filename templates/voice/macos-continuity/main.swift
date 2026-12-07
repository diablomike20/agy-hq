import Foundation
import CoreAudio
import AudioToolbox
import AVFoundation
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

func isAudioProcessRunning(_ obj: AudioObjectID) -> Bool {
    for sel in [kAudioProcessPropertyIsRunning, kAudioProcessPropertyIsRunningOutput, kAudioProcessPropertyIsRunningInput] {
        var addr = AudioObjectPropertyAddress(
            mSelector: sel,
            mScope: kAudioObjectPropertyScopeGlobal,
            mElement: kAudioObjectPropertyElementMain
        )
        var running: UInt32 = 0
        var size = UInt32(MemoryLayout<UInt32>.size)
        if AudioObjectGetPropertyData(obj, &addr, 0, nil, &size, &running) == noErr && running != 0 {
            return true
        }
    }
    return false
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

    // Pushes synthesized DTMF audio at the current activeEpoch so an earlier barge-in
    // clear_output never drops the fallback touch-tone.
    func pushCurrentEpoch(pcmBytes: Data) {
        lock.lock()
        let ep = activeEpoch
        lock.unlock()
        push(epoch: ep, pcmBytes: pcmBytes)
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
            // Write anti-phase (+v on ch0, -v on ch1) into BlackHole 2ch.
            // macOS avconferenced AUVPAggregate enables a reference tap on BlackHole 2ch's output
            // stream and downmixes (L+R)/2 as its AEC echo reference, while taking ch0 as mic input.
            // Anti-phase makes the AEC reference sum identically to 0.0 so Voice Processing never
            // cancels out TX speech, while ch0 delivers full-level unaltered speech to the callee.
            if abl.count == 1 {
                if let buf = abl.first, let mData = buf.mData {
                    let ptr = mData.assumingMemoryBound(to: Float.self)
                    let bCh = max(Int(buf.mNumberChannels), 1)
                    let frames = Int(buf.mDataByteSize) / (MemoryLayout<Float>.size * bCh)
                    let lim = min(frames, mono.count)
                    for f in 0..<lim {
                        let v = mono[f]
                        ptr[f * bCh] = v
                        if bCh >= 2 {
                            ptr[f * bCh + 1] = -v
                            for c in 2..<bCh { ptr[f * bCh + c] = 0 }
                        }
                    }
                }
            } else {
                for (bIdx, buf) in abl.enumerated() {
                    guard let mData = buf.mData else { continue }
                    let ptr = mData.assumingMemoryBound(to: Float.self)
                    let bCh = max(Int(buf.mNumberChannels), 1)
                    let frames = Int(buf.mDataByteSize) / (MemoryLayout<Float>.size * bCh)
                    let lim = min(frames, mono.count)
                    let sign: Float = (bIdx == 1) ? -1.0 : (bIdx == 0 ? 1.0 : 0.0)
                    for f in 0..<lim {
                        let v = mono[f] * sign
                        for c in 0..<bCh { ptr[f * bCh + c] = v }
                    }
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
        // Prevent SIGPIPE termination on trailing audio writes when Go closes the socket on hangup,
        // guaranteeing ctrl.shutdown() always restores the user's default microphone.
        var noSigPipe: Int32 = 1
        _ = setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))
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
    private let stateLock = NSLock()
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
    private var dialConfirmed = false
    private var callSeenActive = false
    private var hangupRequested = false
    private var fsmStage = 0 // 0=dialing, 1=ringing, 2=connected, 3=ended
    private var inactiveStreak = 0
    private var statePollTimer: DispatchSourceTimer?
    private var txSeq: UInt32 = 0
    private var rxSeq: UInt32 = 0

    init(sock: UnixFrameSocket, micRestorePath: String) {
        self.sock = sock
        self.micRestorePath = micRestorePath
    }

    private func isStoppedOrHuman() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped || humanJoined
    }

    private func isStopped() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopped
    }

    private func isDialConfirmed() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return dialConfirmed
    }

    private func markDialConfirmed() {
        stateLock.lock()
        dialConfirmed = true
        stateLock.unlock()
    }

    func handleControl(_ msg: [String: Any], epoch: UInt32) {
        let op = msg["op"] as? String ?? ""
        switch op {
        case "dial":
            let dest = msg["destination"] as? String ?? ""
            let callID = msg["callId"] as? String ?? ""
            stateLock.lock()
            self.monitorAudio = msg["monitorAudio"] as? Bool ?? false
            stateLock.unlock()
            startDial(callID: callID, destination: dest)
        case "clear_output":
            txRing.clear(newEpoch: epoch)
        case "set_monitor_audio":
            let en = msg["enabled"] as? Bool ?? false
            stateLock.lock()
            monitorAudio = en
            let active = en && !humanJoined && !stopped
            stateLock.unlock()
            monitor.setEnabled(active)
            sock.sendJSON(["event": "monitor_updated", "enabled": en])
        case "send_dtmf":
            let digits = msg["digits"] as? String ?? ""
            sendQueue.async { [weak self] in
                guard let self = self, !self.isStoppedOrHuman() else { return }
                let (method, detail) = self.sendDTMFDigits(digits)
                self.sock.sendJSON([
                    "event": "dtmf_sent",
                    "digits": digits,
                    "method": method,
                    "detail": detail
                ])
            }
        case "handover":
            let mode = msg["mode"] as? String ?? "desktop"
            stateLock.lock()
            humanJoined = true
            stateLock.unlock()
            stopAudioEngines()
            restoreDefaultInput()
            sock.sendJSON(["event": "state", "state": "human_joined", "handoverVia": mode])
        case "hangup":
            stateLock.lock()
            let joined = humanJoined
            hangupRequested = true
            stateLock.unlock()
            if !joined {
                pressAXEndButton()
            }
            shutdown(reason: "owner_hangup")
        default:
            break
        }
    }

    func handleTXAudio(epoch: UInt32, data: Data) {
        if isStoppedOrHuman() { return }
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

        stateLock.lock()
        let mon = monitorAudio
        stateLock.unlock()
        monitor.setEnabled(mon)

        let tx = BlackHoleTXEngine(devID: bhID, txRing: txRing, monitor: monitor) { [weak self] credits in
            guard let self = self, !self.isStoppedOrHuman() else { return }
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
            DispatchQueue.main.async {
                let cfg = NSWorkspace.OpenConfiguration()
                cfg.activates = false
                NSWorkspace.shared.open(url, configuration: cfg, completionHandler: nil)
            }
        }
        sock.sendJSON(["event": "state", "state": "dialing"])
        startCallStatePoller()

        // Poll briefly for the outbound Call confirmation prompt on macOS Notification Center /
        // Phone / FaceTime (never clicking incoming call Accept/Answer banners).
        let confirmDelays: [Double] = [0.6, 1.1, 1.7, 2.4, 3.2, 4.2, 5.2]
        for delay in confirmDelays {
            DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self = self, !self.isStopped(), !self.isDialConfirmed() else { return }
                if self.clickOutboundCallConfirm() {
                    self.markDialConfirmed()
                }
            }
        }
    }

    private func startProcessTapAttachLoop() {
        if #available(macOS 14.2, *) {
            let rx = ProcessTapRXEngine(monitor: monitor) { [weak self] pcm16k in
                guard let self = self, !self.isStoppedOrHuman() else { return }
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
                guard let self = self, let rx = rx, !self.isStoppedOrHuman() else { return }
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

    // Monotonic call-state poller fusing Phone/FaceTime AX active-call windows and CoreAudio
    // avconferenced process activity — replaces buffered `/usr/bin/log stream` parsing (D6).
    private func startCallStatePoller() {
        self.dialStartedAt = Date()
        let timer = DispatchSource.makeTimerSource(queue: DispatchQueue.global(qos: .userInitiated))
        timer.schedule(deadline: .now() + .milliseconds(400), repeating: .milliseconds(350))
        timer.setEventHandler { [weak self] in
            guard let self = self, !self.isStopped() else { return }
            self.pollCallStateTick()
        }
        timer.resume()
        self.statePollTimer = timer
    }

    private func hasActiveContinuityCallUI() -> (hasCallWindow: Bool, hasDurationTimer: Bool) {
        guard AXIsProcessTrusted() else { return (false, false) }
        for app in runningContinuityApps(bundleIDs: ["com.apple.mobilephone", "com.apple.FaceTime"]) {
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            for win in axWindows(axApp) {
                if app.bundleIdentifier == "com.apple.mobilephone" && isMainRecentsWindow(win) {
                    continue
                }
                if isActiveCallWindow(win) {
                    let hasTimer = axTreeContainsDurationLabel(root: win)
                    return (true, hasTimer)
                }
            }
        }
        return (false, false)
    }

    private func axTreeContainsDurationLabel(root: AXUIElement, depth: Int = 0, maxDepth: Int = 14) -> Bool {
        if depth > maxDepth { return false }
        let role = axStringAttr(root, kAXRoleAttribute)
        if role == (kAXStaticTextRole as String) {
            let val = axStringAttr(root, kAXValueAttribute)
            let title = axStringAttr(root, kAXTitleAttribute)
            for cand in [val, title] {
                if looksLikeCallDuration(cand) {
                    return true
                }
            }
        }
        for child in axChildren(root) {
            if axTreeContainsDurationLabel(root: child, depth: depth + 1, maxDepth: maxDepth) {
                return true
            }
        }
        return false
    }

    private func looksLikeCallDuration(_ s: String) -> Bool {
        let parts = s.split(separator: ":")
        guard parts.count == 2 || parts.count == 3 else { return false }
        for p in parts {
            guard p.count >= 1 && p.count <= 2 && p.allSatisfy({ $0.isNumber }) else { return false }
        }
        return true
    }

    private func detectCallFailureAlert() -> String? {
        guard AXIsProcessTrusted() else { return nil }
        let failureNeedles = [
            "call failed",
            "same wi-fi network",
            "iphone is not available",
            "could not connect"
        ]
        for app in runningContinuityApps(bundleIDs: kContinuityBundleIDs) {
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            let windows = axWindows(axApp)
            let roots = windows.isEmpty ? [axApp] : windows
            for root in roots {
                if app.bundleIdentifier == "com.apple.mobilephone" && isMainRecentsWindow(root) {
                    continue
                }
                if let hit = axTreeFindMatchingText(root: root, needlesLower: failureNeedles) {
                    return hit
                }
            }
        }
        return nil
    }

    private func axTreeFindMatchingText(root: AXUIElement, needlesLower: [String], depth: Int = 0, maxDepth: Int = 14) -> String? {
        if depth > maxDepth { return nil }
        let role = axStringAttr(root, kAXRoleAttribute)
        if role == (kAXStaticTextRole as String) || role == (kAXWindowRole as String) || role == (kAXSheetRole as String) {
            for cand in [axStringAttr(root, kAXValueAttribute), axStringAttr(root, kAXTitleAttribute), axStringAttr(root, kAXDescriptionAttribute)] {
                let lower = cand.lowercased()
                if lower.isEmpty { continue }
                for needle in needlesLower {
                    if lower.contains(needle) {
                        return cand
                    }
                }
            }
        }
        for child in axChildren(root) {
            if let hit = axTreeFindMatchingText(root: child, needlesLower: needlesLower, depth: depth + 1, maxDepth: maxDepth) {
                return hit
            }
        }
        return nil
    }

    private func pollCallStateTick() {
        let elapsed = Date().timeIntervalSince(dialStartedAt)
        let procs = findContinuityAudioProcessObjects()
        let audioActive = procs.contains(where: { isAudioProcessRunning($0) })
        let uiState = hasActiveContinuityCallUI()
        let anyActive = audioActive || uiState.hasCallWindow

        stateLock.lock()
        let stage = fsmStage
        let confirmed = dialConfirmed
        let seenActive = callSeenActive
        let human = humanJoined
        stateLock.unlock()

        if !human && elapsed >= 2.0, let failMsg = detectCallFailureAlert() {
            sock.sendJSON(["event": "warning", "detail": "Continuity call failed: \(failMsg)"])
            shutdown(reason: "error")
            return
        }

        if anyActive {
            stateLock.lock()
            inactiveStreak = 0
            dialConfirmed = true
            if stage < 1 {
                fsmStage = 1
                stateLock.unlock()
                sock.sendJSON(["event": "state", "state": "ringing"])
                return
            }
            if stage < 2 && (uiState.hasDurationTimer || (audioActive && elapsed >= 2.0)) {
                fsmStage = 2
                callSeenActive = true
                stateLock.unlock()
                sock.sendJSON(["event": "state", "state": "connected"])
                return
            }
            if !seenActive && elapsed >= 1.5 {
                callSeenActive = true
            }
            stateLock.unlock()
            return
        }

        // Neither active call UI nor running Continuity audio is present.
        if confirmed && stage < 1 {
            stateLock.lock()
            fsmStage = 1
            stateLock.unlock()
            sock.sendJSON(["event": "state", "state": "ringing"])
        }
        if seenActive || (confirmed && elapsed >= 6.0) {
            stateLock.lock()
            inactiveStreak += 1
            let streak = inactiveStreak
            stateLock.unlock()
            // 4 consecutive ticks (~1.4s) of confirmed inactivity -> call ended cleanly (also resolves B2 post-handover).
            if streak >= 4 {
                let endReason = human ? "handover_detached" : (seenActive ? "remote_hangup" : "no_answer")
                shutdown(reason: endReason)
            }
        } else if elapsed >= 18.0 {
            // Never connected (e.g. confirm banner dismissed or iPhone unreachable).
            shutdown(reason: "no_answer")
        }
    }

    private func runningContinuityApps(bundleIDs: [String] = kContinuityBundleIDs) -> [NSRunningApplication] {
        var found: [NSRunningApplication] = []
        var seen = Set<pid_t>()
        for bid in bundleIDs {
            for app in NSRunningApplication.runningApplications(withBundleIdentifier: bid) {
                if !app.isTerminated && seen.insert(app.processIdentifier).inserted {
                    found.append(app)
                }
            }
        }
        return found
    }

    private func axStringAttr(_ el: AXUIElement, _ attr: String) -> String {
        var obj: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, attr as CFString, &obj) == .success else { return "" }
        return ((obj as? String) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func axChildren(_ el: AXUIElement) -> [AXUIElement] {
        var obj: CFTypeRef?
        guard AXUIElementCopyAttributeValue(el, kAXChildrenAttribute as CFString, &obj) == .success,
              let list = obj as? [AXUIElement] else { return [] }
        return list
    }

    private func axWindows(_ appEl: AXUIElement) -> [AXUIElement] {
        var obj: CFTypeRef?
        guard AXUIElementCopyAttributeValue(appEl, kAXWindowsAttribute as CFString, &obj) == .success,
              let list = obj as? [AXUIElement] else { return [] }
        return list
    }

    private func axElementLabels(_ el: AXUIElement) -> [String] {
        var labels: [String] = []
        for attr in [kAXTitleAttribute, kAXDescriptionAttribute, kAXHelpAttribute] {
            let s = axStringAttr(el, attr)
            if !s.isEmpty { labels.append(s) }
        }
        return labels
    }

    private func axTreeContainsControl(root: AXUIElement, roles: Set<String>, matchingLower: Set<String>, depth: Int = 0, maxDepth: Int = 18) -> Bool {
        if depth > maxDepth { return false }
        let role = axStringAttr(root, kAXRoleAttribute)
        if roles.contains(role) {
            for lbl in axElementLabels(root) {
                if matchingLower.contains(lbl.lowercased()) {
                    return true
                }
            }
        }
        for child in axChildren(root) {
            if axTreeContainsControl(root: child, roles: roles, matchingLower: matchingLower, depth: depth + 1, maxDepth: maxDepth) {
                return true
            }
        }
        return false
    }

    // Distinguishes Phone.app's main Recents/Dialer window (Search field, no active-call controls)
    // from an active call window/banner so in-call DTMF never clicks the new-call Dialer popover.
    private func isMainRecentsWindow(_ win: AXUIElement) -> Bool {
        let hasSearchField = axTreeContainsControl(
            root: win,
            roles: [kAXTextFieldRole as String],
            matchingLower: ["search"]
        )
        let hasInCallControl = isActiveCallWindow(win)
        return hasSearchField && !hasInCallControl
    }

    private func isActiveCallWindow(_ win: AXUIElement) -> Bool {
        let clickableRoles: Set<String> = [
            kAXButtonRole as String,
            kAXCheckBoxRole as String,
            kAXRadioButtonRole as String
        ]
        let inCallLabels: Set<String> = [
            "end", "end call", "leave", "mute", "unmute", "hold", "hide keypad"
        ]
        return axTreeContainsControl(root: win, roles: clickableRoles, matchingLower: inCallLabels)
    }

    @discardableResult
    private func clickOutboundCallConfirm() -> Bool {
        guard AXIsProcessTrusted() else { return false }
        // Prioritize NotificationCenter (where macOS 26 Phone.app posts tel:// confirmation alerts),
        // then Phone.app and FaceTime.app dialogs, strictly skipping the main Recents Dialer popover.
        let order = ["com.apple.notificationcenterui", "com.apple.mobilephone", "com.apple.FaceTime"]
        for app in runningContinuityApps(bundleIDs: order) {
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            let windows = axWindows(axApp)
            let roots = windows.isEmpty ? [axApp] : windows
            for root in roots {
                if app.bundleIdentifier == "com.apple.mobilephone" && isMainRecentsWindow(root) {
                    continue
                }
                if clickAXControl(root: root, matchingLower: ["call"]) {
                    return true
                }
            }
        }
        return false
    }

    private func pressAXEndButton() {
        guard AXIsProcessTrusted() else { return }
        for app in runningContinuityApps() {
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            let windows = axWindows(axApp)
            let roots = windows.isEmpty ? [axApp] : windows
            for root in roots {
                if clickAXControl(root: root, matchingLower: ["end", "end call", "leave"]) {
                    return
                }
            }
        }
    }

    private enum AXDTMFResult {
        case success(String)
        case partial(String)
        case unavailable
    }

    // 2-tier DTMF delivery (D5):
    //  1) AX keypad buttons inside the active call window (native carrier RFC 2833, zero focus steal)
    //  2) Synthesized ITU-T Q.23 in-band audio into BlackHole 2ch (ONLY when 0 digits were pressed via AX)
    private func sendDTMFDigits(_ digits: String) -> (String, String) {
        let axTrusted = AXIsProcessTrusted()
        if axTrusted {
            switch pressAXKeypadDigits(digits) {
            case .success(let axDetail):
                return ("ax", axDetail)
            case .partial(let partialDetail):
                // Never replay in-band after partial AX digits were already dialed (prevents double-dialing).
                sock.sendJSON(["event": "warning", "detail": partialDetail])
                return ("ax_partial", partialDetail)
            case .unavailable:
                break
            }
        }
        let pcm = synthesizeDTMF24k(digits)
        if !pcm.isEmpty {
            txRing.pushCurrentEpoch(pcmBytes: pcm)
        }
        let reason = axTrusted
            ? "active call keypad not found via AX; fell back to inband audio"
            : "AXIsProcessTrusted()==false; fell back to inband audio (run `hq call setup` to grant Accessibility for native RFC 2833 DTMF)"
        return ("inband", reason)
    }

    private func dtmfLabelAliases(for digit: String) -> [String] {
        switch digit {
        case "*":
            return ["*", "star", "asterisk"]
        case "#":
            return ["#", "pound", "hash", "number sign"]
        default:
            return [digit.lowercased()]
        }
    }

    private func matchesKeypadDigit(_ el: AXUIElement, digit: String) -> Bool {
        let role = axStringAttr(el, kAXRoleAttribute)
        guard role == (kAXButtonRole as String) || role == (kAXCheckBoxRole as String) else { return false }
        let aliases = dtmfLabelAliases(for: digit)
        for raw in [axStringAttr(el, kAXTitleAttribute), axStringAttr(el, kAXDescriptionAttribute)] {
            let lower = raw.lowercased()
            if lower.isEmpty { continue }
            for alias in aliases {
                if lower == alias ||
                    lower.hasPrefix(alias + " ") ||
                    lower.hasPrefix(alias + "\n") ||
                    lower.hasPrefix(alias + ",") {
                    return true
                }
            }
        }
        return false
    }

    private func findAXKeypadDigit(root: AXUIElement, digit: String, depth: Int = 0, maxDepth: Int = 18) -> AXUIElement? {
        if depth > maxDepth { return nil }
        if matchesKeypadDigit(root, digit: digit) {
            return root
        }
        for child in axChildren(root) {
            if let hit = findAXKeypadDigit(root: child, digit: digit, depth: depth + 1, maxDepth: maxDepth) {
                return hit
            }
        }
        return nil
    }

    private func clickAXKeypadDigit(root: AXUIElement, digit: String) -> Bool {
        guard let el = findAXKeypadDigit(root: root, digit: digit) else { return false }
        return AXUIElementPerformAction(el, kAXPressAction as CFString) == .success
    }

    private func pressAXKeypadDigits(_ digits: String) -> AXDTMFResult {
        guard AXIsProcessTrusted() else { return .unavailable }
        let cleanDigits = digits.filter { $0 != "w" && $0 != "W" && $0 != "," }
        guard !cleanDigits.isEmpty else { return .success("pause-only") }

        // Gather candidate roots with Active Call windows strictly first, excluding Phone's main
        // Recents/Dialer window so we never type digits into the new-call dialer popover.
        var prioritized: [(String, AXUIElement)] = []
        var secondary: [(String, AXUIElement)] = []
        for app in runningContinuityApps() {
            let bid = app.bundleIdentifier ?? "unknown"
            let axApp = AXUIElementCreateApplication(app.processIdentifier)
            let windows = axWindows(axApp)
            if windows.isEmpty {
                secondary.append((bid, axApp))
                continue
            }
            for win in windows {
                if isActiveCallWindow(win) {
                    prioritized.append((bid, win))
                } else if !(bid == "com.apple.mobilephone" && isMainRecentsWindow(win)) {
                    secondary.append((bid, win))
                }
            }
        }
        let targets = prioritized + secondary
        for (bid, root) in targets {
            // Only click "Keypad" if keypad digits are NOT already visible (prevents toggling closed).
            if findAXKeypadDigit(root: root, digit: "1") == nil {
                var expanded = clickAXControl(root: root, matchingLower: ["keypad", "show keypad"])
                if !expanded {
                    if clickAXControl(root: root, matchingLower: ["more", "show more"]) {
                        Thread.sleep(forTimeInterval: 0.20)
                        expanded = clickAXControl(root: root, matchingLower: ["keypad", "show keypad"])
                    }
                }
                if expanded {
                    for _ in 0..<6 {
                        Thread.sleep(forTimeInterval: 0.10)
                        if findAXKeypadDigit(root: root, digit: "1") != nil {
                            break
                        }
                    }
                }
            }
            guard findAXKeypadDigit(root: root, digit: String(cleanDigits.first!)) != nil else {
                continue
            }
            var pressedCount = 0
            for ch in digits {
                if ch == "w" || ch == "W" || ch == "," {
                    Thread.sleep(forTimeInterval: 0.50)
                    continue
                }
                if clickAXKeypadDigit(root: root, digit: String(ch)) {
                    pressedCount += 1
                    Thread.sleep(forTimeInterval: 0.18)
                }
            }
            if pressedCount == cleanDigits.count {
                return .success("pressed \(pressedCount) digit(s) in \(bid)")
            }
            if pressedCount > 0 {
                return .partial("partially pressed \(pressedCount)/\(cleanDigits.count) digit(s) in \(bid); skipping inband replay to avoid double-dial")
            }
        }
        return .unavailable
    }

    @discardableResult
    private func clickAXControl(root: AXUIElement, matchingLower: Set<String>, depth: Int = 0, maxDepth: Int = 18) -> Bool {
        if depth > maxDepth { return false }
        let clickableRoles: Set<String> = [
            kAXButtonRole as String,
            kAXCheckBoxRole as String,
            kAXRadioButtonRole as String,
            kAXMenuItemRole as String
        ]
        let role = axStringAttr(root, kAXRoleAttribute)
        if clickableRoles.contains(role) {
            for lbl in axElementLabels(root) {
                if matchingLower.contains(lbl.lowercased()) {
                    if AXUIElementPerformAction(root, kAXPressAction as CFString) == .success {
                        return true
                    }
                }
            }
        }
        for child in axChildren(root) {
            if clickAXControl(root: child, matchingLower: matchingLower, depth: depth + 1, maxDepth: maxDepth) {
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
        stateLock.lock()
        if stopped {
            stateLock.unlock()
            return
        }
        stopped = true
        fsmStage = 3
        let needFailClosedEnd = !humanJoined && !hangupRequested && (dialConfirmed || callSeenActive) &&
            reason != "remote_hangup" && reason != "handover_detached" && reason != "no_answer"
        if needFailClosedEnd {
            hangupRequested = true
        }
        stateLock.unlock()

        statePollTimer?.cancel()
        statePollTimer = nil
        stopAudioEngines()
        // B1: Never leave an active Continuity call open on the room mic if worker exits/crashes.
        if needFailClosedEnd {
            pressAXEndButton()
            Thread.sleep(forTimeInterval: 0.15)
        }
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

// MARK: - CLI Entrypoint & Truthful TCC Probes (B8)

// Verifies real kTCCServiceAudioCapture permission (not merely AudioHardwareCreateProcessTap == noErr,
// which silently delivers 0.0 samples when TCC is denied). Renders an inaudible silent-bus 1 kHz test
// tone into BlackHole 2ch (zero speaker noise) and asserts non-zero peak amplitude on a global tap IOProc.
func probeAudioCapturePermission() -> (granted: Bool, detail: String) {
    if #available(macOS 14.2, *) {
        guard let bhID = findAudioDeviceByUID(kBlackHole2chUID) else {
            // Still create/destroy a tap so macOS registers the app in System Audio Recording TCC if needed.
            let desc = CATapDescription(stereoGlobalTapButExcludeProcesses: [])
            desc.name = "HQDoctorProbe"
            desc.isPrivate = true
            var tapID = AudioObjectID(kAudioObjectUnknown)
            if AudioHardwareCreateProcessTap(desc, &tapID) == noErr && tapID != AudioObjectID(kAudioObjectUnknown) {
                _ = AudioHardwareDestroyProcessTap(tapID)
            }
            return (false, "BlackHole 2ch missing; cannot run live non-zero tap probe")
        }

        // 1. Start a silent-bus 1 kHz probe tone onto BlackHole 2ch (never audible on real speakers).
        var tonePhase: Double = 0.0
        let bhRate = getDeviceNominalSampleRate(bhID)
        var toneProcID: AudioDeviceIOProcID?
        let toneSt = AudioDeviceCreateIOProcIDWithBlock(&toneProcID, bhID, nil) { _, _, _, outData, _ in
            let outList = UnsafeMutableAudioBufferListPointer(outData)
            for buf in outList {
                guard let raw = buf.mData else { continue }
                let ch = max(1, Int(buf.mNumberChannels))
                let frames = Int(buf.mDataByteSize) / (MemoryLayout<Float>.size * ch)
                let ptr = raw.assumingMemoryBound(to: Float.self)
                for f in 0..<frames {
                    let s = Float(0.08 * sin(2.0 * Double.pi * 1000.0 * tonePhase / bhRate))
                    tonePhase += 1.0
                    for c in 0..<ch {
                        ptr[f * ch + c] = s
                    }
                }
            }
        }
        guard toneSt == noErr, let validToneProc = toneProcID else {
            return (false, "failed to create BlackHole 2ch probe render IOProc")
        }
        if AudioDeviceStart(bhID, validToneProc) != noErr {
            _ = AudioDeviceDestroyIOProcID(bhID, validToneProc)
            return (false, "failed to start BlackHole 2ch probe render IOProc")
        }
        defer {
            _ = AudioDeviceStop(bhID, validToneProc)
            _ = AudioDeviceDestroyIOProcID(bhID, validToneProc)
        }

        // 2. Attach a private ProcessTap aggregate device & measure peak captured sample amplitude.
        let desc = CATapDescription(stereoGlobalTapButExcludeProcesses: [])
        desc.name = "HQDoctorLiveProbe"
        desc.isPrivate = true
        desc.muteBehavior = .unmuted
        var tapID = AudioObjectID(kAudioObjectUnknown)
        let tapSt = AudioHardwareCreateProcessTap(desc, &tapID)
        guard tapSt == noErr, tapID != AudioObjectID(kAudioObjectUnknown) else {
            return (false, "AudioHardwareCreateProcessTap failed (\(tapSt))")
        }
        defer { _ = AudioHardwareDestroyProcessTap(tapID) }

        guard let tapUID = getCFStringProperty(tapID, kAudioTapPropertyUID), !tapUID.isEmpty else {
            return (false, "missing AudioTap UID")
        }
        let aggUID = "com.agyhq.probe-agg.\(UUID().uuidString)"
        let aggDesc: [String: Any] = [
            kAudioAggregateDeviceNameKey as String: "HQDoctorProbeAgg",
            kAudioAggregateDeviceUIDKey as String: aggUID,
            kAudioAggregateDeviceIsPrivateKey as String: true,
            kAudioAggregateDeviceIsStackedKey as String: false,
            kAudioAggregateDeviceTapAutoStartKey as String: true,
            kAudioAggregateDeviceTapListKey as String: [
                [
                    kAudioSubTapUIDKey as String: tapUID,
                    kAudioSubTapDriftCompensationKey as String: true
                ]
            ]
        ]
        var aggID = AudioDeviceID(kAudioObjectUnknown)
        guard AudioHardwareCreateAggregateDevice(aggDesc as CFDictionary, &aggID) == noErr,
              aggID != AudioDeviceID(kAudioObjectUnknown) else {
            return (false, "failed to create probe aggregate device")
        }
        defer { _ = AudioHardwareDestroyAggregateDevice(aggID) }

        let peakLock = NSLock()
        var maxAbs: Float = 0.0
        var callbacks = 0
        var rxProcID: AudioDeviceIOProcID?
        let rxSt = AudioDeviceCreateIOProcIDWithBlock(&rxProcID, aggID, nil) { _, inData, _, _, _ in
            let inList = UnsafeMutableAudioBufferListPointer(UnsafeMutablePointer(mutating: inData))
            var localMax: Float = 0.0
            for buf in inList {
                guard let raw = buf.mData, buf.mDataByteSize > 0 else { continue }
                let count = Int(buf.mDataByteSize) / MemoryLayout<Float>.size
                let ptr = raw.assumingMemoryBound(to: Float.self)
                for i in 0..<count {
                    let a = abs(ptr[i])
                    if a > localMax { localMax = a }
                }
            }
            peakLock.lock()
            callbacks += 1
            if localMax > maxAbs { maxAbs = localMax }
            peakLock.unlock()
        }
        guard rxSt == noErr, let validRxProc = rxProcID else {
            return (false, "failed to attach probe tap IOProc")
        }
        if AudioDeviceStart(aggID, validRxProc) != noErr {
            _ = AudioDeviceDestroyIOProcID(aggID, validRxProc)
            return (false, "failed to start probe tap IOProc")
        }
        defer {
            _ = AudioDeviceStop(aggID, validRxProc)
            _ = AudioDeviceDestroyIOProcID(aggID, validRxProc)
        }

        for _ in 0..<18 {
            Thread.sleep(forTimeInterval: 0.025)
            peakLock.lock()
            let cur = maxAbs
            peakLock.unlock()
            if cur > 1e-4 {
                return (true, String(format: "verified live ProcessTap audio capture (peak=%.4f)", cur))
            }
        }
        peakLock.lock()
        let finalPeak = maxAbs
        let finalCB = callbacks
        peakLock.unlock()
        return (false, String(format: "ProcessTap returned silence (peak=%.6f over %d callbacks — grant System Audio Recording Only to HQContinuityHelper.app)", finalPeak, finalCB))
    }
    return (false, "macOS 14.2+ required for AudioHardwareCreateProcessTap")
}

func checkMicrophonePermission(prompt: Bool) -> Bool {
    let st = AVCaptureDevice.authorizationStatus(for: .audio)
    if st == .authorized { return true }
    if !prompt || st == .denied || st == .restricted {
        return false
    }
    let sem = DispatchSemaphore(value: 0)
    var granted = false
    AVCaptureDevice.requestAccess(for: .audio) { ok in
        granted = ok
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 20.0)
    return granted
}

func buildDoctorReport(promptPermissions: Bool) -> [String: Any] {
    if promptPermissions {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
    }
    let curIn = getDefaultInputDevice()
    let curUID = getDeviceUID(curIn) ?? ""
    let hasBH = findAudioDeviceByUID(kBlackHole2chUID) != nil
    let micBusy = curIn != AudioDeviceID(kAudioObjectUnknown) && isDeviceRunningSomewhere(curIn)
    let micGranted = checkMicrophonePermission(prompt: promptPermissions)
    let (audioCaptureOK, audioDetail) = probeAudioCapturePermission()
    let axTrusted: Bool
    if promptPermissions {
        let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
        axTrusted = AXIsProcessTrustedWithOptions(opts)
        RunLoop.main.run(until: Date().addingTimeInterval(0.4))
    } else {
        axTrusted = AXIsProcessTrusted()
    }
    return [
        "bundleId": Bundle.main.bundleIdentifier ?? "com.agyhq.continuity-helper",
        "micGranted": micGranted,
        "axTrusted": axTrusted,
        "audioCaptureGranted": audioCaptureOK,
        "audioCaptureDetail": audioDetail,
        "blackHole2chFound": hasBH,
        "defaultInputUid": curUID,
        "defaultInputBusy": micBusy
    ]
}

func writeJSONReport(_ report: [String: Any], outPath: String) {
    if let data = try? JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted]) {
        if !outPath.isEmpty {
            try? data.write(to: URL(fileURLWithPath: outPath), options: .atomic)
        } else if let str = String(data: data, encoding: .utf8) {
            print(str)
        }
    }
}

func runDoctorMode(outPath: String) {
    writeJSONReport(buildDoctorReport(promptPermissions: false), outPath: outPath)
}

func runOnboardMode(outPath: String) {
    writeJSONReport(buildDoctorReport(promptPermissions: true), outPath: outPath)
}

func runRestoreMicMode(_ uid: String) {
    if let devID = findAudioDeviceByUID(uid), setDefaultInputDevice(devID) {
        print("restored:\(uid)")
        exit(0)
    }
    fputs("failed to restore input device \(uid)\n", stderr)
    exit(1)
}

func runPromptAXMode() {
    let app = NSApplication.shared
    app.setActivationPolicy(.prohibited)
    let opts = [kAXTrustedCheckOptionPrompt.takeUnretainedValue() as String: true] as CFDictionary
    let trusted = AXIsProcessTrustedWithOptions(opts)
    // Pump the main RunLoop briefly so the macOS TCC XPC registration completes cleanly.
    RunLoop.main.run(until: Date().addingTimeInterval(0.4))
    let report: [String: Any] = [
        "bundleId": Bundle.main.bundleIdentifier ?? "com.agyhq.continuity-helper",
        "axTrusted": trusted
    ]
    writeJSONReport(report, outPath: "")
    exit(0)
}

var sockPath = ""
var micRestorePath = ""
var doctorMode = false
var onboardMode = false
var doctorOutPath = ""
var promptAXMode = false
var restoreUID = ""

for arg in CommandLine.arguments.dropFirst() {
    if arg == "--doctor" {
        doctorMode = true
    } else if arg == "--onboard" {
        onboardMode = true
    } else if arg == "--prompt-ax" {
        promptAXMode = true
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
if onboardMode {
    runOnboardMode(outPath: doctorOutPath)
    exit(0)
}
if promptAXMode {
    runPromptAXMode()
}
if !restoreUID.isEmpty {
    runRestoreMicMode(restoreUID)
}
guard !sockPath.isEmpty else {
    fputs("usage: HQContinuityHelper --sock=<path> [--mic-restore=<path>] | --doctor | --onboard | --prompt-ax | --restore-mic=<uid>\n", stderr)
    exit(2)
}

// Initialize AppKit as a prohibited background app and pump NSApplication.shared.run() on the
// main thread so LaunchServices/WindowServer/TCC events and NSWorkspace.runningApplications
// updates are always processed while socket I/O runs on a dedicated background queue.
let app = NSApplication.shared
app.setActivationPolicy(.prohibited)

do {
    let sock = try UnixFrameSocket(path: sockPath)
    let ctrl = ContinuityController(sock: sock, micRestorePath: micRestorePath)

    signal(SIGPIPE, SIG_IGN)
    signal(SIGTERM, SIG_IGN)
    signal(SIGINT, SIG_IGN)
    let termSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: DispatchQueue.global(qos: .userInteractive))
    termSrc.setEventHandler {
        ctrl.shutdown(reason: "sigterm")
        exit(0)
    }
    termSrc.resume()
    let intSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: DispatchQueue.global(qos: .userInteractive))
    intSrc.setEventHandler {
        ctrl.shutdown(reason: "sigint")
        exit(0)
    }
    intSrc.resume()

    sock.sendJSON([
        "event": "ready",
        "bundleId": Bundle.main.bundleIdentifier ?? "com.agyhq.continuity-helper",
        "axTrusted": AXIsProcessTrusted()
    ])

    let readerQueue = DispatchQueue(label: "com.agyhq.continuity.reader", qos: .userInteractive)
    readerQueue.async {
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
        DispatchQueue.main.async {
            NSApplication.shared.terminate(nil)
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.5) {
            exit(0)
        }
    }

    withExtendedLifetime((ctrl, termSrc, intSrc)) {
        app.run()
    }
} catch {
    fputs("HQContinuityHelper error: \(error)\n", stderr)
    exit(1)
}
