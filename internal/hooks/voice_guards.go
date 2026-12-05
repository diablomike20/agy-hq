package hooks

import (
	"regexp"
)

var (
	reVoiceGatewayDirect = regexp.MustCompile(`(?i)(?:^|[\s;&|("'` + "`" + `])(?:go\s+run\s+\S*cmd/hq|["'\\]*(?:\S+/)?hq["']*)\s+call\s+(?:start|worker)\b`)
	reVoiceRawPropose    = regexp.MustCompile(`(?i)(?:^|[\s;&|("'` + "`" + `])(?:go\s+run\s+\S*cmd/hq|["'\\]*(?:\S+/)?hq["']*)\s+propose\b[^;&|\n]*--type(?:=|\s+)["']?voice_call\b`)
	reVoiceDirectDial    = regexp.MustCompile(`(?i)(?:\bopen\b[^;&|\n]*\b(?:tel:|facetime(?:-audio)?:)|\bHQContinuityHelper\b|\bapi\.twilio\.com/2010-04-01/Accounts/[^\s]*Calls\b)`)
)

// blockedVoiceCallShellReason denies raw voice_call proposals and direct dialing/helper
// execution in shell sessions, enforcing canonical `hq call propose` + `hq approve` (VC-2).
func blockedVoiceCallShellReason(cmdLine string) string {
	if reVoiceRawPropose.MatchString(cmdLine) {
		return "Blocked by agy-hq Voice Call policy (VC-2): do not wrap voice_call in raw `hq propose`; stage outbound calls via `hq call propose --to=... --callee=... --goal=...` so the CallPlan is validated and SHA-256-pinned."
	}
	if reVoiceGatewayDirect.MatchString(cmdLine) {
		return "Blocked by agy-hq Voice Call policy (VC-2): `hq call start` and `hq call worker` are approval-only internal execution targets; stage outbound calls via `hq call propose` and execute via `hq approve`."
	}
	if reVoiceDirectDial.MatchString(cmdLine) {
		return "Blocked by agy-hq Voice Call policy (VC-2): direct dialing (`open tel:`, `facetime:`, `HQContinuityHelper`, or Twilio Calls API) is prohibited; stage outbound calls via `hq call propose`."
	}
	return ""
}
