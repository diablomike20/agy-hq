package voice

import (
	"encoding/binary"
	"math"
)

// Resampler performs stateful windowed-sinc anti-aliased resampling between
// arbitrary integer sample rates (e.g. 48k<->16k, 24k<->8k, 16k<->8k, 24k<->48k)
// on 16-bit signed little-endian mono PCM without chunk-boundary clicks.
type Resampler struct {
	inRate   int
	outRate  int
	ratio    float64
	cutoff   float64
	halfTaps int
	history  []float64
	phase    float64
}

// NewResampler constructs a stateful mono PCM resampler from inRate Hz to outRate Hz.
func NewResampler(inRate, outRate int) *Resampler {
	if inRate <= 0 {
		inRate = 16000
	}
	if outRate <= 0 {
		outRate = 16000
	}
	ratio := float64(inRate) / float64(outRate)
	cutoff := 0.92
	if ratio > 1.0 {
		cutoff = 0.92 / ratio
	}
	halfTaps := 12
	return &Resampler{
		inRate:   inRate,
		outRate:  outRate,
		ratio:    ratio,
		cutoff:   cutoff,
		halfTaps: halfTaps,
		history:  make([]float64, halfTaps*2),
	}
}

// ProcessBytes resamples 16-bit little-endian mono PCM bytes.
func (r *Resampler) ProcessBytes(in []byte) []byte {
	if r.inRate == r.outRate {
		cp := make([]byte, len(in))
		copy(cp, in)
		return cp
	}
	nIn := len(in) / 2
	if nIn == 0 {
		return nil
	}
	samples := make([]int16, nIn)
	for i := 0; i < nIn; i++ {
		samples[i] = int16(binary.LittleEndian.Uint16(in[i*2:]))
	}
	resampled := r.ProcessSamples(samples)
	out := make([]byte, len(resampled)*2)
	for i, s := range resampled {
		binary.LittleEndian.PutUint16(out[i*2:], uint16(s))
	}
	return out
}

// ProcessSamples resamples 16-bit mono PCM samples while preserving filter state.
func (r *Resampler) ProcessSamples(in []int16) []int16 {
	if len(in) == 0 {
		return nil
	}
	if r.inRate == r.outRate {
		cp := make([]int16, len(in))
		copy(cp, in)
		return cp
	}
	buf := make([]float64, len(r.history)+len(in))
	copy(buf, r.history)
	for i, s := range in {
		buf[len(r.history)+i] = float64(s)
	}

	estOut := int(float64(len(in))/r.ratio) + 4
	out := make([]int16, 0, estOut)
	limit := float64(len(buf) - r.halfTaps - 1)
	pos := float64(r.halfTaps) + r.phase

	for pos < limit {
		center := int(math.Floor(pos))
		frac := pos - float64(center)
		var acc, wsum float64
		for k := -r.halfTaps + 1; k <= r.halfTaps; k++ {
			idx := center + k
			if idx < 0 || idx >= len(buf) {
				continue
			}
			x := float64(k) - frac
			w := sinc(x*r.cutoff) * hannWindow(x, float64(r.halfTaps))
			acc += buf[idx] * w
			wsum += w
		}
		val := 0.0
		if wsum != 0 {
			val = acc / wsum
		}
		if val > 32767 {
			val = 32767
		} else if val < -32768 {
			val = -32768
		}
		out = append(out, int16(math.Round(val)))
		pos += r.ratio
	}

	// Retain tail samples for continuity across consecutive chunks.
	keep := r.halfTaps * 2
	if len(buf) >= keep {
		copy(r.history, buf[len(buf)-keep:])
	}
	consumed := pos - float64(r.halfTaps)
	r.phase = consumed - float64(len(in))
	if r.phase < 0 {
		r.phase = 0
	}
	return out
}

func sinc(x float64) float64 {
	if math.Abs(x) < 1e-9 {
		return 1.0
	}
	px := math.Pi * x
	return math.Sin(px) / px
}

func hannWindow(x, halfWidth float64) float64 {
	if math.Abs(x) >= halfWidth {
		return 0
	}
	return 0.5 * (1.0 + math.Cos(math.Pi*x/halfWidth))
}

// ComputeRMSdBFS computes the RMS level in dBFS (-96.0 for digital silence) of s16le mono PCM.
func ComputeRMSdBFS(pcm []byte) float64 {
	n := len(pcm) / 2
	if n == 0 {
		return -96.0
	}
	var sumSq float64
	for i := 0; i < n; i++ {
		s := float64(int16(binary.LittleEndian.Uint16(pcm[i*2:]))) / 32768.0
		sumSq += s * s
	}
	rms := math.Sqrt(sumSq / float64(n))
	if rms < 1e-5 {
		return -96.0
	}
	db := 20.0 * math.Log10(rms)
	if db < -96.0 {
		return -96.0
	}
	return db
}

// HoldDetector tracks continuous non-speech or hold-music energy to gate
// continuous uplink audio during long IVR hold queues without dropping live speech.
type HoldDetector struct {
	nonSpeechFrames int
	speechFrames    int
	inHold          bool
}

// ObserveFrame feeds a 20ms frame (with RMS dBFS and whether speech-band modulation
// or remote transcription activity is present) and returns true when Hold Mode is active.
func (h *HoldDetector) ObserveFrame(rmsDBFS float64, hasSpeechActivity bool) bool {
	if hasSpeechActivity {
		h.speechFrames++
		h.nonSpeechFrames = 0
		if h.speechFrames >= 3 {
			h.inHold = false
		}
		return h.inHold
	}
	h.speechFrames = 0
	// Continuous silence or steady-band background music without speech transcription for >= 10s (500 x 20ms frames).
	if rmsDBFS < -42.0 || !hasSpeechActivity {
		h.nonSpeechFrames++
		if h.nonSpeechFrames >= 500 {
			h.inHold = true
		}
	}
	return h.inHold
}

// Reset clears hold-mode state.
func (h *HoldDetector) Reset() {
	h.nonSpeechFrames = 0
	h.speechFrames = 0
	h.inHold = false
}
