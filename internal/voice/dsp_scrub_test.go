package voice

import (
	"encoding/binary"
	"math"
	"strings"
	"testing"
	"time"
)

func TestMuLawRoundTrip(t *testing.T) {
	pcm := make([]byte, 320)
	for i := 0; i < 160; i++ {
		v := int16(math.Sin(2*math.Pi*440*float64(i)/8000.0) * 16000.0)
		binary.LittleEndian.PutUint16(pcm[i*2:], uint16(v))
	}
	ulaw := PCM16LEToMuLaw(pcm)
	if len(ulaw) != 160 {
		t.Fatalf("expected 160 ulaw bytes, got %d", len(ulaw))
	}
	decoded := MuLawToPCM16LE(ulaw)
	if len(decoded) != len(pcm) {
		t.Fatalf("expected %d decoded bytes, got %d", len(pcm), len(decoded))
	}
	var errSum, sigSum float64
	for i := 0; i < 160; i++ {
		orig := float64(int16(binary.LittleEndian.Uint16(pcm[i*2:])))
		dec := float64(int16(binary.LittleEndian.Uint16(decoded[i*2:])))
		errSum += (orig - dec) * (orig - dec)
		sigSum += orig * orig
	}
	snrDB := 10 * math.Log10(sigSum/errSum)
	if snrDB < 30.0 {
		t.Fatalf("u-law round-trip SNR too low: %.2f dB", snrDB)
	}
}

func TestResamplerAndDTMFGoertzelRoundTrip(t *testing.T) {
	// Synthesize DTMF at 24kHz, downsample to 16kHz via Resampler, detect all digits via Goertzel.
	raw24k, err := SynthesizeDTMF("159*0#", 24000)
	if err != nil {
		t.Fatalf("SynthesizeDTMF: %v", err)
	}
	rs := NewResampler(24000, 16000)
	var pcm16k []byte
	for off := 0; off < len(raw24k); off += 960 {
		end := off + 960
		if end > len(raw24k) {
			end = len(raw24k)
		}
		pcm16k = append(pcm16k, rs.ProcessBytes(raw24k[off:end])...)
	}

	det := NewToneDetector(16000)
	events := det.FeedPCM16LE(pcm16k)
	var got strings.Builder
	for _, ev := range events {
		if ev.Kind == "dtmf" {
			got.WriteString(ev.Digit)
		}
	}
	if got.String() != "159*0#" {
		t.Fatalf("expected decoded DTMF '159*0#', got %q", got.String())
	}
}

func TestToneDetectorCallProgress(t *testing.T) {
	// Generate 400ms of North American busy tone (480 + 620 Hz) at 16kHz.
	samples := 16000 * 400 / 1000
	pcm := make([]byte, samples*2)
	for i := 0; i < samples; i++ {
		tm := float64(i) / 16000.0
		v := 0.35*math.Sin(2*math.Pi*480*tm) + 0.35*math.Sin(2*math.Pi*620*tm)
		binary.LittleEndian.PutUint16(pcm[i*2:], uint16(int16(v*32767)))
	}
	det := NewToneDetector(16000)
	events := det.FeedPCM16LE(pcm)
	foundBusy := false
	for _, ev := range events {
		if ev.Kind == "busy" {
			foundBusy = true
		}
	}
	if !foundBusy {
		t.Fatalf("expected busy call-progress event, got %+v", events)
	}
}

func TestScrubTranscriptSpokenAndNumericPII(t *testing.T) {
	in := "My card is four one one one one one one one one one one one one one one one, " +
		"my SSN is one two three four five six seven eight nine, " +
		"routing number 021000021, call me at 415-555-0188 or target 800-555-0199."
	out := ScrubTranscript("", in, "+18005550199")
	if !strings.Contains(out, "[REDACTED_CARD]") {
		t.Fatalf("expected spoken Luhn card redacted, got %q", out)
	}
	if !strings.Contains(out, "[REDACTED_SSN]") {
		t.Fatalf("expected spoken 9-digit SSN redacted, got %q", out)
	}
	if !strings.Contains(out, "[REDACTED_SENSITIVE_NUMBER]") {
		t.Fatalf("expected routing number redacted, got %q", out)
	}
	if !strings.Contains(out, "[REDACTED_PHONE]") {
		t.Fatalf("expected non-target phone redacted, got %q", out)
	}
	if !strings.Contains(out, "800-555-0199") {
		t.Fatalf("expected approved target phone preserved, got %q", out)
	}
}

func TestDTMFPlayoutDurationAndIVRInstruction(t *testing.T) {
	if got := dtmfPlayoutDuration("1"); got != 450*time.Millisecond {
		t.Fatalf("expected 450ms for single digit, got %v", got)
	}
	if got := dtmfPlayoutDuration("1w2#"); got != 1550*time.Millisecond {
		t.Fatalf("expected 1550ms for 1w2#, got %v", got)
	}
	prompt := BuildSystemInstruction(CallPlan{
		CalleeName:      "Acme Fence",
		DestinationE164: "+14085550100",
		Goal:            "Ask for estimate",
	})
	if !strings.Contains(prompt, "AUTOMATED MENUS / IVR") || !strings.Contains(prompt, "send_dtmf") {
		t.Fatalf("expected explicit IVR send_dtmf instruction, got: %s", prompt)
	}
}
