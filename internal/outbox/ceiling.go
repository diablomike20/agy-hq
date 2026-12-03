package outbox

import "strings"

// SilentDeliveryCeilingReason is the DowngradedBy marker set when an [Auto] worker
// whose leased event declares delivery=silent_ledger exceeds its allowed tier ceiling (RFC-0033 SD-1).
const SilentDeliveryCeilingReason = "silent_delivery_ceiling"

// ApplySilentDeliveryCeiling enforces RFC-0033 §3.5 on an OutboxItem before outbox.Add:
//   - When deliveryPolicy is "silent_ledger":
//   - Non-critical items are clamped to TierSilentLedger.
//   - Critical items are clamped to TierBriefRollup (never TierInterrupt).
//   - Any clamped item records DowngradedBy = "silent_delivery_ceiling".
//   - Empty IncidentKey defaults to eventID so repeated notes from one run coalesce.
//
// Returns true if the item's tier was clamped.
func ApplySilentDeliveryCeiling(item *OutboxItem, deliveryPolicy, eventID string) bool {
	if item == nil || !strings.EqualFold(strings.TrimSpace(deliveryPolicy), TierSilentLedger) {
		return false
	}
	if strings.TrimSpace(item.IncidentKey) == "" && strings.TrimSpace(eventID) != "" {
		item.IncidentKey = strings.TrimSpace(eventID)
	}
	requested := normalizeTier(item.Tier)
	if item.Critical {
		if requested == TierInterrupt {
			item.Tier = TierBriefRollup
			item.DowngradedBy = SilentDeliveryCeilingReason
			return true
		}
		return false
	}
	if requested != TierSilentLedger {
		item.Tier = TierSilentLedger
		item.DowngradedBy = SilentDeliveryCeilingReason
		return true
	}
	return false
}
