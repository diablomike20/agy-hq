package voice

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
)

var (
	dtmfRowFreqs = [4]float64{697, 770, 852, 941}
	dtmfColFreqs = [4]float64{1209, 1336, 1477, 1633}
	dtmfGrid     = [4][4]byte{
		{'1', '2', '3', 'A'},
		{'4', '5', '6', 'B'},
		{'7', '8', '9', 'C'},
		{'*', '0', '#', 'D'},
	}
)

// ValidateDTMFDigits checks that digits contains only valid DTMF keypad symbols
// (0-9, *, #, A-D, and 'w'/'W' for a 500ms pause).
func ValidateDTMFDigits(digits string) (string, error) {
	clean := strings.TrimSpace(digits)
	if clean == "" {
		return "", fmt.Errorf("dtmf digits must not be empty")
	}
	if len(clean) > 32 {
		return "", fmt.Errorf("dtmf sequence too long (%d > 32)", len(clean))
	}
	var out strings.Builder
	for _, r := range clean {
		switch {
		case r >= '0' && r <= '9':
			out.WriteRune(r)
		case r == '*' || r == '#':
			out.WriteRune(r)
		case r >= 'a' && r <= 'd':
			out.WriteRune(r - 'a' + 'A')
		case r >= 'A' && r <= 'D':
			out.WriteRune(r)
		case r == 'w' || r == 'W' || r == ',':
			out.WriteRune('w')
		default:
			return "", fmt.Errorf("unsupported dtmf character %q", r)
		}
	}
	return out.String(), nil
}

// SynthesizeDTMF generates ITU-T Q.23 dual-tone s16le mono PCM at sampleRate Hz
// (100ms tone, 100ms inter-digit silence, 500ms pause for 'w').
func SynthesizeDTMF(digits string, sampleRate int) ([]byte, error) {
	valid, err := ValidateDTMFDigits(digits)
	if err != nil {
		return nil, err
	}
	if sampleRate <= 0 {
		sampleRate = 24000
	}
	toneSamples := (sampleRate * 100) / 1000
	gapSamples := (sampleRate * 100) / 1000
	pauseSamples := (sampleRate * 500) / 1000
	rampSamples := (sampleRate * 5) / 1000 // 5ms cosine ramp prevents spectral clicks

	var out []byte
	for i := 0; i < len(valid); i++ {
		ch := valid[i]
		if ch == 'w' {
			out = append(out, make([]byte, pauseSamples*2)...)
			continue
		}
		f1, f2, ok := dtmfFreqPair(ch)
		if !ok {
			return nil, fmt.Errorf("unknown dtmf digit %q", ch)
		}
		buf := make([]byte, (toneSamples+gapSamples)*2)
		for n := 0; n < toneSamples; n++ {
			t := float64(n) / float64(sampleRate)
			env := 1.0
			if n < rampSamples {
				env = 0.5 * (1.0 - math.Cos(math.Pi*float64(n)/float64(rampSamples)))
			} else if n >= toneSamples-rampSamples {
				rem := toneSamples - 1 - n
				env = 0.5 * (1.0 - math.Cos(math.Pi*float64(rem)/float64(rampSamples)))
			}
			// ITU-T Q.23 twist: high group ~2 dB louder than low group, safely below clipping.
			v := (0.28*math.Sin(2*math.Pi*f1*t) + 0.35*math.Sin(2*math.Pi*f2*t)) * env
			s := int16(math.Round(v * 32767.0))
			binary.LittleEndian.PutUint16(buf[n*2:], uint16(s))
		}
		out = append(out, buf...)
	}
	return out, nil
}

func dtmfFreqPair(ch byte) (float64, float64, bool) {
	for r := 0; r < 4; r++ {
		for c := 0; c < 4; c++ {
			if dtmfGrid[r][c] == ch {
				return dtmfRowFreqs[r], dtmfColFreqs[c], true
			}
		}
	}
	return 0, 0, false
}

// ToneEvent describes a detected call-progress tone or inbound DTMF digit.
type ToneEvent struct {
	Kind  string // "ringback", "busy", "reorder", "sit", "dtmf"
	Digit string // populated when Kind == "dtmf"
}

// ToneDetector runs a 16-bin Goertzel filter bank on mono PCM frames to detect
// North American call-progress tones (440+480 ringback, 480+620 busy/reorder,
// SIT tri-tone) and all 16 inbound DTMF digits uniformly across transports.
type ToneDetector struct {
	sampleRate int
	blockSize  int
	buf        []float64

	lastDTMF        byte
	dtmfHits        int
	dtmfEmitted     bool
	ringbackHits    int
	busyHits        int
	sitHits         int
	ringbackEmitted bool
	busyEmitted     bool
}

// NewToneDetector creates a Goertzel detector for sampleRate Hz mono PCM (40ms analysis blocks).
func NewToneDetector(sampleRate int) *ToneDetector {
	if sampleRate <= 0 {
		sampleRate = 16000
	}
	blockSize := (sampleRate * 40) / 1000 // 40ms window gives 25 Hz bin spacing
	return &ToneDetector{
		sampleRate: sampleRate,
		blockSize:  blockSize,
		buf:        make([]float64, 0, blockSize*2),
	}
}

// FeedPCM16LE ingests s16le mono PCM bytes and returns any newly detected tone events.
func (d *ToneDetector) FeedPCM16LE(pcm []byte) []ToneEvent {
	n := len(pcm) / 2
	for i := 0; i < n; i++ {
		s := float64(int16(binary.LittleEndian.Uint16(pcm[i*2:]))) / 32768.0
		d.buf = append(d.buf, s)
	}
	var events []ToneEvent
	for len(d.buf) >= d.blockSize {
		block := d.buf[:d.blockSize]
		if ev, ok := d.analyzeBlock(block); ok {
			events = append(events, ev)
		}
		remaining := len(d.buf) - d.blockSize
		copy(d.buf[:remaining], d.buf[d.blockSize:])
		d.buf = d.buf[:remaining]
	}
	return events
}

func (d *ToneDetector) analyzeBlock(block []float64) (ToneEvent, bool) {
	var totalEnergy float64
	for _, x := range block {
		totalEnergy += x * x
	}
	if totalEnergy < 1e-4 {
		d.lastDTMF = 0
		d.dtmfHits = 0
		d.dtmfEmitted = false
		return ToneEvent{}, false
	}

	// 1. Check inbound DTMF 4x4 grid.
	bestRow, bestRowP, secondRowP := -1, 0.0, 0.0
	for r, f := range dtmfRowFreqs {
		p := goertzelPower(block, f, d.sampleRate)
		if p > bestRowP {
			secondRowP = bestRowP
			bestRowP = p
			bestRow = r
		} else if p > secondRowP {
			secondRowP = p
		}
	}
	bestCol, bestColP, secondColP := -1, 0.0, 0.0
	for c, f := range dtmfColFreqs {
		p := goertzelPower(block, f, d.sampleRate)
		if p > bestColP {
			secondColP = bestColP
			bestColP = p
			bestCol = c
		} else if p > secondColP {
			secondColP = p
		}
	}
	normEnergy := totalEnergy * float64(len(block)) * 0.25
	if bestRow >= 0 && bestCol >= 0 &&
		bestRowP > normEnergy*0.18 && bestColP > normEnergy*0.18 &&
		bestRowP > secondRowP*4.0 && bestColP > secondColP*4.0 {
		ch := dtmfGrid[bestRow][bestCol]
		if ch == d.lastDTMF {
			d.dtmfHits++
		} else {
			d.lastDTMF = ch
			d.dtmfHits = 1
			d.dtmfEmitted = false
		}
		if d.dtmfHits >= 2 && !d.dtmfEmitted {
			d.dtmfEmitted = true
			return ToneEvent{Kind: "dtmf", Digit: string(ch)}, true
		}
		return ToneEvent{}, false
	}
	d.lastDTMF = 0
	d.dtmfHits = 0
	d.dtmfEmitted = false

	// 2. Check North American call-progress tones.
	p440 := goertzelPower(block, 440, d.sampleRate)
	p480 := goertzelPower(block, 480, d.sampleRate)
	p620 := goertzelPower(block, 620, d.sampleRate)
	if p440 > normEnergy*0.18 && p480 > normEnergy*0.18 && p620 < p480*0.25 {
		d.ringbackHits++
		d.busyHits = 0
		if d.ringbackHits >= 5 && !d.ringbackEmitted {
			d.ringbackEmitted = true
			return ToneEvent{Kind: "ringback"}, true
		}
		return ToneEvent{}, false
	}
	if p480 > normEnergy*0.18 && p620 > normEnergy*0.18 && p440 < p480*0.25 {
		d.busyHits++
		d.ringbackHits = 0
		if d.busyHits >= 5 && !d.busyEmitted {
			d.busyEmitted = true
			return ToneEvent{Kind: "busy"}, true
		}
		return ToneEvent{}, false
	}
	// SIT intercept tone frequencies (913.8 / 1370.6 / 1776.7 Hz).
	pSIT1 := goertzelPower(block, 913.8, d.sampleRate)
	pSIT2 := goertzelPower(block, 1370.6, d.sampleRate)
	pSIT3 := goertzelPower(block, 1776.7, d.sampleRate)
	if pSIT1 > normEnergy*0.45 || pSIT2 > normEnergy*0.45 || pSIT3 > normEnergy*0.45 {
		d.sitHits++
		if d.sitHits >= 4 {
			d.sitHits = 0
			return ToneEvent{Kind: "sit"}, true
		}
	} else {
		d.sitHits = 0
	}
	return ToneEvent{}, false
}

func goertzelPower(block []float64, freq float64, sampleRate int) float64 {
	omega := 2.0 * math.Pi * freq / float64(sampleRate)
	coeff := 2.0 * math.Cos(omega)
	var s0, s1, s2 float64
	for _, x := range block {
		s0 = x + coeff*s1 - s2
		s2 = s1
		s1 = s0
	}
	return s1*s1 + s2*s2 - coeff*s1*s2
}
