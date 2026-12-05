package voice

import (
	"regexp"
	"strings"

	"github.com/zjshen14/agy-hq/internal/redact"
)

var (
	reNumericPAN     = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	reContextualSSN  = regexp.MustCompile(`(?i)\b(?:ssn|social\s+security(?:\s+number)?|itin|tax\s+id)\s*(?:is|:|#)?\s*(?:\d[\s-]?){9}\b`)
	reContextualAcct = regexp.MustCompile(`(?i)\b(?:account|acct|routing|aba|pin|cvv|cvc|security\s+code|passcode|date\s+of\s+birth|dob|birthday)\s*(?:number|num|is|:|#)?\s*[0-9][0-9\s\-/]{2,20}\b`)
	reGenericPhone   = regexp.MustCompile(`(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b`)
	reWordToken      = regexp.MustCompile(`[A-Za-z0-9'-]+`)
)

var spokenDigitWords = map[string]string{
	"zero": "0", "oh": "0", "o": "0",
	"one": "1", "two": "2", "three": "3", "four": "4",
	"five": "5", "six": "6", "seven": "7", "eight": "8", "nine": "9",
}

// ScrubTranscript redacts sensitive spoken or numeric PII (Luhn-valid card numbers,
// SSNs/ITINs, DOBs, routing/account numbers, Vault denylist terms, and non-target
// phone numbers) before writing transcripts to disk or UI (RFC-0034 VC-5).
func ScrubTranscript(vaultDir, text, targetPhoneE164 string) string {
	clean := redact.StripInvisibleUnicode(text)
	if strings.TrimSpace(clean) == "" {
		return clean
	}

	// 1. Apply core Vault denylist, secrets, home paths, and dashed SSN redaction.
	clean = redact.ScrubForUntrustedOutput(vaultDir, clean)
	clean = redact.SSNPattern().ReplaceAllString(clean, "[REDACTED_SSN]")

	// 2. Redact contextual numeric SSN/ITIN/account/DOB/PIN/CVV phrases before generic digit-run scanning.
	clean = reContextualSSN.ReplaceAllString(clean, "[REDACTED_SSN]")
	clean = reContextualAcct.ReplaceAllString(clean, "[REDACTED_SENSITIVE_NUMBER]")

	// 3. Redact spoken number-word runs (e.g. "four one one one ..." for card/SSN/phone).
	clean = redactSpokenDigitRuns(clean, targetPhoneE164)

	// 4. Redact Luhn-valid numeric card numbers (13-19 digits).
	clean = reNumericPAN.ReplaceAllStringFunc(clean, func(m string) string {
		digits := digitsOnly(m)
		if len(digits) >= 13 && len(digits) <= 19 && passesLuhn(digits) {
			return "[REDACTED_CARD]"
		}
		return m
	})

	// 5. Redact non-target phone numbers while keeping the approved callee target readable.
	targetDigits := digitsOnly(targetPhoneE164)
	clean = reGenericPhone.ReplaceAllStringFunc(clean, func(m string) string {
		d := digitsOnly(m)
		if targetDigits != "" && (d == targetDigits || "1"+d == targetDigits || d == "1"+targetDigits) {
			return m
		}
		return "[REDACTED_PHONE]"
	})

	return clean
}

type wordSpan struct {
	start int
	end   int
	lower string
}

func redactSpokenDigitRuns(text, targetPhoneE164 string) string {
	locs := reWordToken.FindAllStringIndex(text, -1)
	if len(locs) < 6 {
		return text
	}
	spans := make([]wordSpan, len(locs))
	for i, loc := range locs {
		spans[i] = wordSpan{
			start: loc[0],
			end:   loc[1],
			lower: strings.ToLower(text[loc[0]:loc[1]]),
		}
	}

	targetDigits := digitsOnly(targetPhoneE164)
	type replacement struct {
		start int
		end   int
		label string
	}
	var reps []replacement

	i := 0
	for i < len(spans) {
		var digits strings.Builder
		runStart := i
		j := i
		for j < len(spans) {
			w := spans[j].lower
			if (w == "double" || w == "triple") && j+1 < len(spans) {
				if d, ok := tokenToDigits(spans[j+1].lower); ok && len(d) == 1 {
					if w == "double" {
						digits.WriteString(d + d)
					} else {
						digits.WriteString(d + d + d)
					}
					j += 2
					continue
				}
			}
			if d, ok := tokenToDigits(w); ok {
				digits.WriteString(d)
				j++
				continue
			}
			// Allow a single filler ("dash", "space") inside a long spoken number.
			if (w == "dash" || w == "hyphen" || w == "space") && digits.Len() > 0 && j+1 < len(spans) {
				if _, ok := tokenToDigits(spans[j+1].lower); ok {
					j++
					continue
				}
			}
			break
		}

		dStr := digits.String()
		if len(dStr) >= 9 {
			label := ""
			switch {
			case len(dStr) >= 13 && len(dStr) <= 19 && passesLuhn(dStr):
				label = "[REDACTED_CARD]"
			case len(dStr) == 9:
				label = "[REDACTED_SSN]"
			case len(dStr) == 10 || (len(dStr) == 11 && strings.HasPrefix(dStr, "1")):
				if targetDigits == "" || (dStr != targetDigits && "1"+dStr != targetDigits) {
					label = "[REDACTED_PHONE]"
				}
			case len(dStr) >= 12:
				label = "[REDACTED_SENSITIVE_NUMBER]"
			}
			if label != "" {
				reps = append(reps, replacement{
					start: spans[runStart].start,
					end:   spans[j-1].end,
					label: label,
				})
				i = j
				continue
			}
		}
		if j > i {
			i = j
		} else {
			i++
		}
	}

	if len(reps) == 0 {
		return text
	}
	var out strings.Builder
	cursor := 0
	for _, r := range reps {
		out.WriteString(text[cursor:r.start])
		out.WriteString(r.label)
		cursor = r.end
	}
	out.WriteString(text[cursor:])
	return out.String()
}

func tokenToDigits(lower string) (string, bool) {
	if d, ok := spokenDigitWords[lower]; ok {
		return d, true
	}
	if lower != "" && isAllDigits(lower) {
		return lower, true
	}
	return "", false
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}

func digitsOnly(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func passesLuhn(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if alt {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		alt = !alt
	}
	return sum%10 == 0
}
