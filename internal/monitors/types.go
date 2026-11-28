package monitors

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/yamlmini"
)

const (
	StateSchemaVersion      = 1
	MaxActiveMonitors       = 25
	MinIntervalSeconds      = 60
	DefaultIntervalSeconds  = 300
	DefaultMinETADeltaMins  = 10
	DefaultTTL              = 24 * time.Hour
	MaxTTL                  = 72 * time.Hour
	MaxBodyBytes            = 512 * 1024
	DefaultHTTPTimeout      = 8 * time.Second
	MaxConsecutivePermErrs  = 5
	MonitorProviderProtocol = "hq-monitor-provider/v1"
)

const (
	StatusActive    = "active"
	StatusPaused    = "paused"
	StatusCompleted = "completed"
	StatusExpired   = "expired"
)

const (
	KindHTTPJSON     = "http_json"
	KindHTTPText     = "http_text"
	KindICSFeed      = "ics_feed"
	KindPackProvider = "pack_provider"
)

// DefaultAbnormalStatuses alert even on the initial baseline seed poll.
var DefaultAbnormalStatuses = []string{
	"cancelled", "canceled", "delayed", "outage", "degraded", "major_outage", "partial_outage", "failed", "disrupted", "fault",
}

// Config captures optional monitor security settings from <vault>/config.yaml (`monitors:`).
type Config struct {
	AllowedHosts []string `json:"allowedHosts,omitempty"`
}

// LoadConfig reads the optional `monitors:` block from <vault>/config.yaml.
func LoadConfig(vaultDir string) Config {
	raw, err := os.ReadFile(filepath.Join(vaultDir, "config.yaml"))
	if err != nil {
		return Config{}
	}
	return ParseConfig(string(raw))
}

// ParseConfig parses the top-level `monitors:` YAML section.
func ParseConfig(content string) Config {
	var cfg Config
	inMonitors := false
	inAllowedHosts := false
	for _, rawLine := range yamlmini.Lines(content) {
		clean := yamlmini.StripComment(rawLine)
		if clean == "" {
			continue
		}
		indent := yamlmini.LeadingIndent(rawLine)
		if indent == 0 {
			inMonitors = strings.HasPrefix(clean, "monitors:")
			inAllowedHosts = false
			continue
		}
		if !inMonitors {
			continue
		}
		if indent == 2 {
			inAllowedHosts = false
			k, v, ok := yamlmini.SplitKV(clean)
			if !ok {
				continue
			}
			if k == "allowed_hosts" {
				inAllowedHosts = true
				if list, isList := yamlmini.ParseInlineList(v); isList {
					for _, h := range list {
						if trimmed := strings.ToLower(strings.TrimSpace(h)); trimmed != "" {
							cfg.AllowedHosts = append(cfg.AllowedHosts, trimmed)
						}
					}
					inAllowedHosts = false
				}
			}
			continue
		}
		if inAllowedHosts && indent >= 4 {
			if rest, isItem := yamlmini.TrimListItem(clean); isItem {
				if h := strings.ToLower(strings.TrimSpace(yamlmini.UnquoteScalar(rest))); h != "" {
					cfg.AllowedHosts = append(cfg.AllowedHosts, h)
				}
			}
		}
	}
	return cfg
}

// SourceSpec describes one live source attached to a Monitor (1..3 sources supported).
type SourceSpec struct {
	ID              string            `json:"id"`                        // e.g. "origin_board", "dest_board", "statuspage"
	URL             string            `json:"url,omitempty"`             // https:// URL for http_json / http_text / ics_feed
	Provider        string            `json:"provider,omitempty"`        // "<pack>/<id>" for pack_provider
	Params          map[string]string `json:"params,omitempty"`          // optional params for pack_provider
	EventMatch      string            `json:"eventMatch,omitempty"`      // optional substring filter for ics_feed
	StatusPointer   string            `json:"statusPointer,omitempty"`   // RFC 6901 JSON Pointer for http_json
	ETAPointer      string            `json:"etaPointer,omitempty"`      // RFC 6901 JSON Pointer
	DelayPointer    string            `json:"delayPointer,omitempty"`    // RFC 6901 JSON Pointer
	LocationPointer string            `json:"locationPointer,omitempty"` // RFC 6901 JSON Pointer
	SummaryPointer  string            `json:"summaryPointer,omitempty"`  // RFC 6901 JSON Pointer
	UpdatedPointer  string            `json:"updatedPointer,omitempty"`  // RFC 6901 JSON Pointer for source_updated_at
	FieldPointers   map[string]string `json:"fieldPointers,omitempty"`   // optional extra watched JSON pointers
	StatusRegex     string            `json:"statusRegex,omitempty"`     // RE2 regex (group 1 or full match) for http_text
	ETARegex        string            `json:"etaRegex,omitempty"`        // RE2 regex
	DelayRegex      string            `json:"delayRegex,omitempty"`      // RE2 regex
	LocationRegex   string            `json:"locationRegex,omitempty"`   // RE2 regex
	SummaryRegex    string            `json:"summaryRegex,omitempty"`    // RE2 regex
	UpdatedRegex    string            `json:"updatedRegex,omitempty"`    // RE2 regex for source_updated_at
}

// DeltaPolicy configures material-change thresholds for a Monitor.
type DeltaPolicy struct {
	MinETADeltaMinutes int      `json:"minEtaDeltaMinutes,omitempty"`
	AlertOnStatus      *bool    `json:"alertOnStatus,omitempty"`
	AlertOnLocation    *bool    `json:"alertOnLocation,omitempty"`
	WatchFields        []string `json:"watchFields,omitempty"`
	AlertOnFirstPoll   bool     `json:"alertOnFirstPoll,omitempty"`
	AbnormalStatuses   []string `json:"abnormalStatuses,omitempty"`
}

// EffectiveAlertOnStatus defaults to true.
func (d DeltaPolicy) EffectiveAlertOnStatus() bool {
	if d.AlertOnStatus != nil {
		return *d.AlertOnStatus
	}
	return true
}

// EffectiveAlertOnLocation defaults to true.
func (d DeltaPolicy) EffectiveAlertOnLocation() bool {
	if d.AlertOnLocation != nil {
		return *d.AlertOnLocation
	}
	return true
}

// EffectiveMinETADelta returns MinETADeltaMinutes (default 10).
func (d DeltaPolicy) EffectiveMinETADelta() int {
	if d.MinETADeltaMinutes > 0 {
		return d.MinETADeltaMinutes
	}
	return DefaultMinETADeltaMins
}

// Snapshot is a normalized, anti-cue-sanitized observation from one or more live sources.
type Snapshot struct {
	Status          string            `json:"status"`
	ETA             string            `json:"eta,omitempty"`
	DelayMinutes    *int              `json:"delayMinutes,omitempty"`
	Location        string            `json:"location,omitempty"`
	Summary         string            `json:"summary,omitempty"`
	Fields          map[string]string `json:"fields,omitempty"`
	SourceID        string            `json:"sourceId"`
	SourceUpdatedAt string            `json:"sourceUpdatedAt,omitempty"`
	FetchedAt       string            `json:"fetchedAt"`
	SupersededNote  string            `json:"supersededNote,omitempty"`
}

// Monitor is an ephemeral, Goal-bound 0-token live poller persisted in <vault>/memory/monitors/state.json.
type Monitor struct {
	ID                string       `json:"id"`
	Title             string       `json:"title"`
	Scope             string       `json:"scope,omitempty"`
	GoalSlug          string       `json:"goalSlug,omitempty"`
	ChecklistItemID   string       `json:"checklistItemId,omitempty"`
	SpaceSlug         string       `json:"spaceSlug,omitempty"`
	Status            string       `json:"status"` // active | paused | completed | expired
	Kind              string       `json:"kind"`   // http_json | http_text | ics_feed | pack_provider
	Sources           []SourceSpec `json:"sources"`
	IntervalSeconds   int          `json:"intervalSeconds"`
	ActiveFrom        string       `json:"activeFrom,omitempty"`
	ExpiresAt         string       `json:"expiresAt"`
	TerminalStatuses  []string     `json:"terminalStatuses,omitempty"`
	CriticalStatuses  []string     `json:"criticalStatuses,omitempty"`
	Delta             DeltaPolicy  `json:"delta"`
	Baseline          *Snapshot    `json:"baseline,omitempty"`     // Last DELIVERED snapshot
	LastObserved      *Snapshot    `json:"lastObserved,omitempty"` // Most recent poll snapshot
	PendingOutboxID   string       `json:"pendingOutboxId,omitempty"`
	LastCheckedAt     string       `json:"lastCheckedAt,omitempty"`
	NextPollAt        string       `json:"nextPollAt,omitempty"`
	ConsecutiveErrors int          `json:"consecutiveErrors,omitempty"`
	LastError         string       `json:"lastError,omitempty"`
	CreatedAt         string       `json:"createdAt"`
	UpdatedAt         string       `json:"updatedAt"`
}

// State persists all Monitors under store.RankMonitors = 31.
type State struct {
	SchemaVersion int       `json:"schemaVersion"`
	Monitors      []Monitor `json:"monitors"`
}

// RunOptions configures RunDue and CheckOne execution.
type RunOptions struct {
	Now               time.Time
	DryRun            bool
	AllowTestLoopback bool
}

// CheckResult reports the outcome of evaluating a single Monitor.
type CheckResult struct {
	MonitorID     string    `json:"monitorId"`
	Status        string    `json:"status"` // unchanged | seeded | alerted | completed | expired | error | paused
	DeltaReason   string    `json:"deltaReason,omitempty"`
	OutboxID      string    `json:"outboxId,omitempty"`
	Snapshot      *Snapshot `json:"snapshot,omitempty"`
	Error         string    `json:"error,omitempty"`
	ZeroTokenSave bool      `json:"zeroTokenSave"`
}

// RunReport summarizes a daemon RunDue sweep.
type RunReport struct {
	CheckedAt     string        `json:"checkedAt"`
	Evaluated     int           `json:"evaluated"`
	Alerted       int           `json:"alerted"`
	Expired       int           `json:"expired"`
	Completed     int           `json:"completed"`
	Errors        int           `json:"errors"`
	Results       []CheckResult `json:"results,omitempty"`
	ZeroTokenSave bool          `json:"zeroTokenSave"`
}
