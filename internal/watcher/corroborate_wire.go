package watcher

import (
	"context"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/connector"
	"github.com/zjshen14/agy-hq/internal/outbox"
)

func init() {
	outbox.RegisteredConnectorCorroborationSearcher = searchConnectorForCorroboration
}

// searchConnectorForCorroboration runs a bounded, 0-token read-only connector search for RFC-0031 Mode B
// Verify-Before-Interrupt corroboration (e.g., checking whether a paid receipt or passing build arrived).
func searchConnectorForCorroboration(ctx context.Context, vaultDir, connID, account, query string, maxItems int) ([]outbox.CorroborationSearchCandidate, error) {
	connID = strings.TrimSpace(connID)
	if connID == "" || strings.TrimSpace(query) == "" {
		return nil, nil
	}
	if maxItems <= 0 {
		maxItems = outbox.MaxCorroborationSearchItems
	}
	resp, err := connector.Execute(ctx, vaultDir, connector.ProtocolRequest{
		ProtocolVersion: connector.ProtocolVersionV1,
		Connector:       connID,
		Account:         strings.TrimSpace(account),
		Op:              "poll",
		MaxItems:        maxItems,
		Params: map[string]string{
			"query": query,
		},
	}, false)
	if err != nil {
		return nil, err
	}
	out := make([]outbox.CorroborationSearchCandidate, 0, len(resp.Items))
	for _, it := range resp.Items {
		var ts time.Time
		if rawTS := strings.TrimSpace(it.Timestamp); rawTS != "" {
			if parsed, pErr := time.Parse(time.RFC3339Nano, rawTS); pErr == nil {
				ts = parsed
			} else if parsed, pErr := time.Parse(time.RFC3339, rawTS); pErr == nil {
				ts = parsed
			}
		}
		out = append(out, outbox.CorroborationSearchCandidate{
			ItemID:    strings.TrimSpace(it.ItemID),
			ThreadKey: strings.TrimSpace(it.ThreadKey),
			Sender:    strings.TrimSpace(it.Sender),
			Subject:   strings.TrimSpace(it.SubjectOrRoom),
			Timestamp: ts,
		})
	}
	return out, nil
}
