package voice

import "encoding/binary"

var muLawDecodeTable [256]int16

func init() {
	for i := 0; i < 256; i++ {
		muLawDecodeTable[i] = decodeMuLawSample(byte(i))
	}
}

func decodeMuLawSample(u byte) int16 {
	u = ^u
	sign := u & 0x80
	exponent := (u >> 4) & 0x07
	mantissa := u & 0x0f
	sample := int16(((int(mantissa) << 3) + 0x84) << exponent)
	sample -= 0x84
	if sign != 0 {
		return -sample
	}
	return sample
}

// PCM16ToMuLawSample encodes a single 16-bit linear PCM sample into ITU-T G.711 u-law.
func PCM16ToMuLawSample(sample int16) byte {
	const (
		bias = 0x84
		clip = 32635
	)
	sign := byte(0)
	pcm := int(sample)
	if pcm < 0 {
		sign = 0x80
		pcm = -pcm
	}
	if pcm > clip {
		pcm = clip
	}
	pcm += bias

	exponent := byte(7)
	for mask := 0x4000; (pcm&mask) == 0 && exponent > 0; mask >>= 1 {
		exponent--
	}
	mantissa := byte((pcm >> (exponent + 3)) & 0x0f)
	return ^(sign | (exponent << 4) | mantissa)
}

// MuLawToPCM16LE decodes ITU-T G.711 u-law bytes into 16-bit little-endian mono PCM bytes.
func MuLawToPCM16LE(ulaw []byte) []byte {
	out := make([]byte, len(ulaw)*2)
	for i, b := range ulaw {
		binary.LittleEndian.PutUint16(out[i*2:], uint16(muLawDecodeTable[b]))
	}
	return out
}

// PCM16LEToMuLaw encodes 16-bit little-endian mono PCM bytes into ITU-T G.711 u-law bytes.
func PCM16LEToMuLaw(pcm []byte) []byte {
	n := len(pcm) / 2
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		s := int16(binary.LittleEndian.Uint16(pcm[i*2:]))
		out[i] = PCM16ToMuLawSample(s)
	}
	return out
}
