package approvals

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/events"
	"github.com/zjshen14/agy-hq/internal/store"
)

// DefaultProposalTTL is the standard expiration window for pending outbound approval proposals.
const DefaultProposalTTL = 24 * time.Hour

const DefaultRejectReason = "Rejected by user"

// defaultApprovalExecTimeout bounds deterministic proposal execution so a stalled
// external CLI cannot hang `hq approve` indefinitely.
var defaultApprovalExecTimeout = 120 * time.Second

var (
	reValidProposalID  = regexp.MustCompile(`^prop-[a-z0-9][a-z0-9\-]{3,63}$`)
	reValidSHAPrefix   = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	reOutboundSSN      = regexp.MustCompile(`\b\d{3}-\d{2}-\d{4}\b`)
	reOutboundFinAcct  = regexp.MustCompile(`(?i)\b(?:acct|account|routing|iban)\s*[:#]?\s*[0-9]{6,}\b`)
	reOutboundCardNum  = regexp.MustCompile(`\b(?:\d[ -]?){13,16}\b`)
	reOutboundStreetAd = regexp.MustCompile(`\b\d{2,5}\s+[A-Z][a-zA-Z0-9.\s]{2,28}\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln|Court|Ct|Way)\b`)
)

// ValidateProposalID rejects path traversal, quotes, or malformed proposal identifiers.
func ValidateProposalID(id string) error {
	trimmed := strings.TrimSpace(id)
	if !reValidProposalID.MatchString(trimmed) {
		return fmt.Errorf("invalid proposal id %q (expected prop-<ts>-<hex>)", id)
	}
	return nil
}

// RegisteredApplyPrecondition is an optional hook registered by higher-level packages (e.g., offer/connector)
// to verify remote thread preconditions (such as ExpectedRemoteVersion) right before an approved proposal executes.
var RegisteredApplyPrecondition func(vaultDir string, prop Proposal) error

// Proposal represents an approval-bound action staged in local/memory/pending/<id>.json.
type Proposal struct {
	ID               string            `json:"id"`
	CreatedAt        string            `json:"createdAt"`
	ExpiresAt        string            `json:"expiresAt,omitempty"`
	ConversationID   string            `json:"conversationId,omitempty"`
	ActionType       string            `json:"actionType"`
	Summary          string            `json:"summary"`
	Command          string            `json:"command"`
	CommandArgv      []string          `json:"commandArgv,omitempty"`
	WorkDir          string            `json:"workDir,omitempty"`
	HashVersion      int               `json:"hashVersion,omitempty"`
	SHA256           string            `json:"sha256"`
	IdempotencyKey   string            `json:"idempotencyKey,omitempty"`
	TargetConnector  string            `json:"targetConnector,omitempty"`
	TargetAccount    string            `json:"targetAccount,omitempty"`
	TargetThreadKey  string            `json:"targetThreadKey,omitempty"`
	PayloadSHA256    string            `json:"payloadSha256,omitempty"`
	SupersededBy     string            `json:"supersededBy,omitempty"`
	Status           string            `json:"status"`
	RiskTier         string            `json:"riskTier,omitempty"`
	RiskFlags        []string          `json:"riskFlags,omitempty"`
	ResumeOnDecide   bool              `json:"resumeOnDecide,omitempty"`
	ContinuationNote string            `json:"continuationNote,omitempty"`
	OriginSkill      string            `json:"originSkill,omitempty"`
	Metadata         map[string]string `json:"metadata,omitempty"`
}

// CreateOptions configures structured argv, deferred session resumption, idempotency, and skill attribution.
type CreateOptions struct {
	ActionType        string
	Summary           string
	Command           string
	CommandArgv       []string
	WorkDir           string
	ConversationID    string
	IdempotencyKey    string
	TargetConnector   string
	TargetAccount     string
	TargetThreadKey   string
	PayloadSHA256     string
	PayloadBytes      []byte
	SupersedePrior    bool
	SupersedeConvType bool
	KeepPrior         bool
	ResumeOnDecide    bool
	ContinuationNote  string
	OriginSkill       string
	Metadata          map[string]string
}

// IsExpired returns true if ExpiresAt is set and strictly in the past relative to now.
// Legacy or demo proposals with empty ExpiresAt do not expire automatically.
func (p Proposal) IsExpired(now time.Time) bool {
	exp := strings.TrimSpace(p.ExpiresAt)
	if exp == "" {
		return false
	}
	if now.IsZero() {
		now = time.Now()
	}
	t, err := time.Parse(time.RFC3339Nano, exp)
	if err != nil {
		t, err = time.Parse(time.RFC3339, exp)
		if err != nil {
			return false
		}
	}
	return now.After(t)
}

// InterventionRecord logs an approved, rejected, or expired proposal in local/memory/interventions.jsonl.
type InterventionRecord struct {
	Timestamp string   `json:"timestamp"`
	Decision  string   `json:"decision"`
	Dismissed bool     `json:"dismissed,omitempty"`
	Proposal  Proposal `json:"proposal"`
	Output    string   `json:"output,omitempty"`
	Error     string   `json:"error,omitempty"`
}

func generateID() string {
	return fmt.Sprintf("prop-%d-%s", time.Now().Unix(), store.RandomHex(6))
}

// ComputeHash computes the deterministic SHA-256 checksum over actionType and command.
func ComputeHash(actionType, command string) string {
	sum := sha256.Sum256([]byte(actionType + "\n" + command))
	return hex.EncodeToString(sum[:])
}

// ComputeProposalHash binds CommandArgv canonically when populated, falling back to ComputeHash for string commands.
func ComputeProposalHash(actionType, command string, argv []string) string {
	if len(argv) == 0 {
		return ComputeHash(actionType, command)
	}
	canonicalArgv, _ := json.Marshal(argv)
	sum := sha256.Sum256([]byte(actionType + "\nargv:" + string(canonicalArgv)))
	return hex.EncodeToString(sum[:])
}

func writeLenPrefixed(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
	b.WriteByte('\n')
}

// ComputeProposalHashV2 computes an unambiguous length-prefixed SHA-256 digest over the full execution and lifecycle envelope.
func ComputeProposalHashV2(p Proposal) string {
	var b strings.Builder
	writeLenPrefixed(&b, "hq-proposal-hash-v2")
	writeLenPrefixed(&b, p.ActionType)
	writeLenPrefixed(&b, p.Command)
	b.WriteString("argv_count:")
	b.WriteString(strconv.Itoa(len(p.CommandArgv)))
	b.WriteByte('\n')
	for _, arg := range p.CommandArgv {
		writeLenPrefixed(&b, arg)
	}
	writeLenPrefixed(&b, p.WorkDir)
	writeLenPrefixed(&b, p.TargetConnector)
	writeLenPrefixed(&b, p.TargetAccount)
	writeLenPrefixed(&b, p.TargetThreadKey)
	writeLenPrefixed(&b, p.PayloadSHA256)
	writeLenPrefixed(&b, p.ExpiresAt)
	writeLenPrefixed(&b, p.ConversationID)
	writeLenPrefixed(&b, strconv.FormatBool(p.ResumeOnDecide))
	writeLenPrefixed(&b, p.ContinuationNote)
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

// VerifyProposalHash checks p.SHA256 against ComputeProposalHashV2 (for HashVersion >= 2) or legacy ComputeProposalHash (HashVersion == 0).
func VerifyProposalHash(p Proposal) error {
	var expected string
	if p.HashVersion >= 2 {
		expected = ComputeProposalHashV2(p)
	} else {
		expected = ComputeProposalHash(p.ActionType, p.Command, p.CommandArgv)
	}
	if strings.ToLower(strings.TrimSpace(p.SHA256)) != expected {
		return fmt.Errorf("tampered proposal: stored sha256 %s != computed %s", p.SHA256, expected)
	}
	return nil
}

func idemMarkerPath(vaultDir, idemKey string) string {
	k := strings.TrimSpace(idemKey)
	if k == "" {
		return ""
	}
	return filepath.Join(vaultDir, "memory", "pending", ".idem", sha256HexString(k))
}

func payloadFilePath(vaultDir, propID string) string {
	return filepath.Join(vaultDir, "approvals", "payloads", propID+".json")
}

func removePayloadArtifact(vaultDir, propID string) {
	if strings.TrimSpace(vaultDir) != "" && strings.TrimSpace(propID) != "" {
		_ = os.Remove(payloadFilePath(vaultDir, propID))
	}
}

func removeIdemMarker(vaultDir, idemKey string) {
	if p := idemMarkerPath(vaultDir, idemKey); p != "" {
		_ = os.Remove(p)
	}
}

func lookupExistingIdemProposal(vaultDir, idemPath string, now time.Time) (Proposal, bool) {
	rawID, err := os.ReadFile(idemPath)
	if err != nil {
		return Proposal{}, false
	}
	propID := strings.TrimSpace(string(rawID))
	if ValidateProposalID(propID) != nil {
		_ = os.Remove(idemPath)
		return Proposal{}, false
	}
	pendingPath := filepath.Join(vaultDir, "memory", "pending", propID+".json")
	rawProp, err := os.ReadFile(pendingPath)
	if err != nil {
		_ = os.Remove(idemPath)
		return Proposal{}, false
	}
	var existing Proposal
	if json.Unmarshal(rawProp, &existing) != nil || existing.ID != propID || existing.IsExpired(now) {
		_ = os.Remove(idemPath)
		return Proposal{}, false
	}
	return existing, true
}

// ScanOutboundContextualPII deterministically checks outbound draft/command payloads against
// local/private/pii-denylist.txt and high-sensitivity PII patterns (SSN, street address,
// financial account numbers, private Vault paths) so warning badges are surfaced before human approval.
func ScanOutboundContextualPII(vaultDir, text string) []string {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	seen := make(map[string]bool)
	var flags []string
	addFlag := func(f string) {
		if !seen[f] {
			seen[f] = true
			flags = append(flags, f)
		}
	}

	if vaultDir != "" {
		denylistPath := filepath.Join(vaultDir, "private", "pii-denylist.txt")
		if raw, err := os.ReadFile(denylistPath); err == nil {
			lowerText := strings.ToLower(text)
			for _, line := range strings.Split(string(raw), "\n") {
				term := strings.TrimSpace(line)
				if term == "" || strings.HasPrefix(term, "#") || len(term) < 3 {
					continue
				}
				if strings.Contains(lowerText, strings.ToLower(term)) {
					addFlag("denylist_pii_match")
					break
				}
			}
		}
	}
	if reOutboundSSN.MatchString(text) {
		addFlag("ssn_pattern")
	}
	if reOutboundFinAcct.MatchString(text) || reOutboundCardNum.MatchString(text) {
		addFlag("financial_account_number")
	}
	if reOutboundStreetAd.MatchString(text) {
		addFlag("street_address")
	}
	if strings.Contains(text, "local/private/") {
		addFlag("private_vault_reference")
	}
	return flags
}

// CreateWithMetadata stages a new pending proposal with optional structured metadata, 24h TTL,
// and automatic outbound contextual-PII warning inspection.
func CreateWithMetadata(vaultDir, actionType, summary, command, workDir, convID string, meta map[string]string) (Proposal, error) {
	return CreateWithOptions(vaultDir, CreateOptions{
		ActionType:     actionType,
		Summary:        summary,
		Command:        command,
		WorkDir:        workDir,
		ConversationID: convID,
		Metadata:       meta,
	})
}

// CreateWithOptions stages a pending proposal supporting structured CommandArgv, deferred resumption, and skill attribution.
func CreateWithOptions(vaultDir string, opts CreateOptions) (Proposal, error) {
	actionType := strings.TrimSpace(opts.ActionType)
	if actionType == "voice_call" {
		if err := validateVoiceCallCommandArgv(opts.CommandArgv, len(opts.PayloadBytes) > 0 || strings.TrimSpace(opts.PayloadSHA256) != ""); err != nil {
			return Proposal{}, err
		}
	}
	pendingDir := filepath.Join(vaultDir, "memory", "pending")
	if err := os.MkdirAll(pendingDir, 0o700); err != nil {
		return Proposal{}, err
	}
	now := time.Now()
	idemKey := strings.TrimSpace(opts.IdempotencyKey)
	idemPath := idemMarkerPath(vaultDir, idemKey)
	id := generateID()
	reservedIdem := false
	if idemPath != "" {
		if existing, ok := lookupExistingIdemProposal(vaultDir, idemPath, now); ok {
			return existing, nil
		}
		f, oErr := store.OpenCreateExclNoFollow(idemPath, 0o600)
		if oErr != nil {
			if errors.Is(oErr, os.ErrExist) {
				if existing, ok := lookupExistingIdemProposal(vaultDir, idemPath, now); ok {
					return existing, nil
				}
			}
			return Proposal{}, oErr
		}
		_, _ = f.WriteString(id + "\n")
		_ = f.Sync()
		_ = f.Close()
		reservedIdem = true
	}

	propTTL := loadPolicyProposalTTL(vaultDir)
	expiresAt := now.Add(propTTL).UTC().Format(time.RFC3339)
	if opts.Metadata != nil && strings.TrimSpace(opts.Metadata["expiresAt"]) != "" {
		expiresAt = strings.TrimSpace(opts.Metadata["expiresAt"])
	}
	cmdDisplay := strings.TrimSpace(opts.Command)
	if cmdDisplay == "" && len(opts.CommandArgv) > 0 {
		cmdDisplay = strings.Join(opts.CommandArgv, " ")
	}
	metaCopy := enrichGitBaselineMetadata(strings.TrimSpace(opts.WorkDir), cmdDisplay, opts.Metadata)
	originSkill := strings.TrimSpace(opts.OriginSkill)
	if originSkill == "" && metaCopy != nil {
		originSkill = strings.TrimSpace(metaCopy["originSkill"])
	}

	payloadSHA := strings.ToLower(strings.TrimSpace(opts.PayloadSHA256))
	if len(opts.PayloadBytes) > 0 {
		sum := sha256.Sum256(opts.PayloadBytes)
		computed := hex.EncodeToString(sum[:])
		if payloadSHA != "" && payloadSHA != computed {
			if reservedIdem {
				_ = os.Remove(idemPath)
			}
			return Proposal{}, fmt.Errorf("payload sha256 mismatch (%s != %s)", payloadSHA, computed)
		}
		payloadSHA = computed
	}

	var scanBuf strings.Builder
	scanBuf.WriteString(opts.Summary)
	scanBuf.WriteByte('\n')
	scanBuf.WriteString(cmdDisplay)
	if len(opts.CommandArgv) > 0 {
		scanBuf.WriteByte('\n')
		scanBuf.WriteString(strings.Join(opts.CommandArgv, " "))
	}
	if len(opts.PayloadBytes) > 0 {
		scanBuf.WriteByte('\n')
		scanBuf.Write(opts.PayloadBytes)
	}
	if opts.Metadata != nil {
		for _, k := range []string{"draftPayload", "bodyPreview", "subject"} {
			if v := strings.TrimSpace(opts.Metadata[k]); v != "" {
				scanBuf.WriteByte('\n')
				scanBuf.WriteString(v)
			}
		}
	}
	riskFlags := ScanOutboundContextualPII(vaultDir, scanBuf.String())
	riskTier := "standard"
	if len(riskFlags) > 0 {
		riskTier = "pii_warning"
	}

	prop := Proposal{
		ID:               id,
		CreatedAt:        now.Format(time.RFC3339),
		ExpiresAt:        expiresAt,
		ConversationID:   strings.TrimSpace(opts.ConversationID),
		ActionType:       strings.TrimSpace(opts.ActionType),
		Summary:          strings.TrimSpace(opts.Summary),
		Command:          cmdDisplay,
		CommandArgv:      opts.CommandArgv,
		WorkDir:          strings.TrimSpace(opts.WorkDir),
		HashVersion:      2,
		IdempotencyKey:   idemKey,
		TargetConnector:  strings.TrimSpace(opts.TargetConnector),
		TargetAccount:    strings.TrimSpace(opts.TargetAccount),
		TargetThreadKey:  strings.TrimSpace(opts.TargetThreadKey),
		PayloadSHA256:    payloadSHA,
		Status:           "pending",
		RiskTier:         riskTier,
		RiskFlags:        riskFlags,
		ResumeOnDecide:   opts.ResumeOnDecide,
		ContinuationNote: strings.TrimSpace(opts.ContinuationNote),
		OriginSkill:      originSkill,
		Metadata:         metaCopy,
	}
	prop.SHA256 = ComputeProposalHashV2(prop)

	if len(opts.PayloadBytes) > 0 {
		pDir := filepath.Join(vaultDir, "approvals", "payloads")
		if err := os.MkdirAll(pDir, 0o700); err != nil {
			if reservedIdem {
				_ = os.Remove(idemPath)
			}
			return Proposal{}, err
		}
		if err := store.WriteAtomic(payloadFilePath(vaultDir, id), opts.PayloadBytes, 0o600); err != nil {
			if reservedIdem {
				_ = os.Remove(idemPath)
			}
			return Proposal{}, err
		}
	}

	data, err := json.MarshalIndent(prop, "", "  ")
	if err != nil {
		if reservedIdem {
			_ = os.Remove(idemPath)
		}
		return Proposal{}, err
	}
	dst := filepath.Join(pendingDir, id+".json")
	if err := store.WriteAtomic(dst, append(data, '\n'), 0o600); err != nil {
		if reservedIdem {
			_ = os.Remove(idemPath)
		}
		return Proposal{}, err
	}
	if !opts.KeepPrior {
		if opts.SupersedePrior && prop.TargetThreadKey != "" {
			_, _ = SupersedeByThread(vaultDir, prop.TargetConnector, prop.TargetAccount, prop.TargetThreadKey, prop.ID, now)
		}
		if opts.SupersedeConvType && prop.ConversationID != "" && prop.ActionType != "" {
			_, _ = SupersedeByConvAndType(vaultDir, prop.ConversationID, prop.ActionType, prop.ID, now)
		}
	}
	if RegisteredProposalCreatedHook != nil {
		RegisteredProposalCreatedHook(vaultDir, prop)
	}
	return prop, nil
}

// RegisteredProposalCreatedHook is wired by internal/channels to enqueue optional task_blocked digests.
var RegisteredProposalCreatedHook func(vaultDir string, prop Proposal)

func cleanupPendingArtifacts(vaultDir string, p Proposal) {
	removeIdemMarker(vaultDir, p.IdempotencyKey)
	removePayloadArtifact(vaultDir, p.ID)
	cleanupForwardTempDir(p)
	CleanupApprovalArtifacts(vaultDir, p.ID)
}

func forEachPendingProposal(vaultDir string, fn func(fullPath string, p Proposal) bool) error {
	pendingDir := filepath.Join(vaultDir, "memory", "pending")
	entries, err := os.ReadDir(pendingDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		fileID := strings.TrimSuffix(e.Name(), ".json")
		if ValidateProposalID(fileID) != nil {
			continue
		}
		fullPath := filepath.Join(pendingDir, e.Name())
		data, rErr := os.ReadFile(fullPath)
		if rErr != nil {
			continue
		}
		var p Proposal
		if json.Unmarshal(data, &p) != nil || ValidateProposalID(p.ID) != nil || p.ID != fileID {
			continue
		}
		if !fn(fullPath, p) {
			break
		}
	}
	return nil
}

func settlePendingProposal(vaultDir, fullPath string, p Proposal, status, decision, output, supersededBy string, now time.Time) (Proposal, bool) {
	if os.Remove(fullPath) != nil {
		return Proposal{}, false
	}
	cleanupPendingArtifacts(vaultDir, p)
	p.Status = status
	if supersededBy != "" {
		p.SupersededBy = supersededBy
	}
	appendIntervention(vaultDir, InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  decision,
		Proposal:  p,
		Output:    output,
	})
	return p, true
}

// SupersedeByThread atomically removes older pending proposals targeting the same (connector, account, threadKey)
// and records `"superseded"` entries in interventions.jsonl so stale replies can never be double-approved.
func SupersedeByThread(vaultDir, connector, account, threadKey, newPropID string, now time.Time) ([]Proposal, error) {
	threadKey = strings.TrimSpace(threadKey)
	if threadKey == "" {
		return nil, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	trimConn := strings.TrimSpace(connector)
	trimAcct := strings.TrimSpace(account)
	var superseded []Proposal
	err := forEachPendingProposal(vaultDir, func(fullPath string, p Proposal) bool {
		if p.ID != newPropID &&
			p.TargetConnector == trimConn &&
			p.TargetAccount == trimAcct &&
			p.TargetThreadKey == threadKey {
			if settled, ok := settlePendingProposal(vaultDir, fullPath, p, "superseded", "superseded",
				fmt.Sprintf("Superseded by newer proposal %s on thread %s", newPropID, threadKey), newPropID, now); ok {
				superseded = append(superseded, settled)
			}
		}
		return true
	})
	return superseded, err
}

// ExpireStaleProposals sweeps local/memory/pending/*.json for proposals past ExpiresAt,
// removing them from the pending queue and recording an `"expired"` audit record in interventions.jsonl.
func ExpireStaleProposals(vaultDir string, now time.Time) ([]Proposal, error) {
	if now.IsZero() {
		now = time.Now()
	}
	var expired []Proposal
	err := forEachPendingProposal(vaultDir, func(fullPath string, p Proposal) bool {
		if p.IsExpired(now) {
			if settled, ok := settlePendingProposal(vaultDir, fullPath, p, "expired", "expired",
				fmt.Sprintf("Proposal auto-expired at %s (TTL exceeded)", p.ExpiresAt), "", now); ok {
				expired = append(expired, settled)
			}
		}
		return true
	})
	return expired, err
}

// List returns all active (non-expired) pending proposals sorted by creation time.
func List(vaultDir string) ([]Proposal, error) {
	_, _ = ExpireStaleProposals(vaultDir, time.Now())
	var out []Proposal
	err := forEachPendingProposal(vaultDir, func(_ string, p Proposal) bool {
		out = append(out, p)
		return true
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool {
		ti, ei := time.Parse(time.RFC3339Nano, out[i].CreatedAt)
		tj, ej := time.Parse(time.RFC3339Nano, out[j].CreatedAt)
		if ei == nil && ej == nil && !ti.Equal(tj) {
			return ti.Before(tj)
		}
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// SanitizedApprovalEnv builds a scrubbed environment allowlist for executing approved actions,
// preventing ANTIGRAVITY_CSRF_TOKEN or unrelated developer secrets from leaking into child processes.
func SanitizedApprovalEnv(vaultDir string) []string {
	allowedPrefixes := []string{
		"HOME=",
		"USER=",
		"LOGNAME=",
		"SHELL=",
		"LANG=",
		"LC_",
		"TZ=",
		"TERM=",
		"TMPDIR=",
		"SSH_AUTH_SOCK=",
		"DISPLAY=",
		"XDG_RUNTIME_DIR=",
		"XDG_CONFIG_HOME=",
		"XDG_CACHE_HOME=",
		"HQ_ROOT_DIR=",
		"HQ_HOME_DIR=",
		"HQ_GEMINI_DIR=",
		"HQ_CONFIG_DIR=",
		"HQ_APP_DATA_DIR=",
		"HQ_BRAIN_DIR=",
		"HQ_GMAIL_MOCK_DIR=",
		"HQ_GCHAT_MOCK_DIR=",
		"AGY_ACCOUNT=",
		"ANTIGRAVITY_CREDENTIAL_SCOPE=",
		"ANTIGRAVITY_PLUGIN_SHIM_DIR=",
	}
	var env []string
	for _, kv := range os.Environ() {
		for _, pref := range allowedPrefixes {
			if strings.HasPrefix(kv, pref) {
				env = append(env, kv)
				break
			}
		}
	}

	pathVal := os.Getenv("PATH")
	var pathParts []string
	if exe, eErr := os.Executable(); eErr == nil && exe != "" {
		pathParts = append(pathParts, filepath.Dir(exe))
	}
	if pathVal != "" {
		pathParts = append(pathParts, pathVal)
	}
	if home, hErr := os.UserHomeDir(); hErr == nil && home != "" {
		// Append ~/.local/bin AFTER system PATH so user-writable wrappers cannot shadow /usr/bin/git or /usr/bin/gh.
		pathParts = append(pathParts, filepath.Join(home, ".local", "bin"))
	}
	if len(pathParts) > 0 {
		env = append(env, "PATH="+strings.Join(pathParts, string(os.PathListSeparator)))
	}

	if strings.TrimSpace(vaultDir) != "" {
		env = append(env, "HQ_VAULT_DIR="+vaultDir)
	} else if v := strings.TrimSpace(os.Getenv("HQ_VAULT_DIR")); v != "" {
		env = append(env, "HQ_VAULT_DIR="+v)
	}
	return env
}

// ApproveProposal verifies the SHA-256 prefix and TTL, executes the staged command deterministically in Go
// (using CommandArgv without sh -c when available and a scrubbed environment), logs to interventions.jsonl,
// and enqueues a continuation event if ResumeOnDecide is enabled.
func ApproveProposal(vaultDir, id, shaPrefix string) (string, error) {
	id = strings.TrimSpace(id)
	if err := ValidateProposalID(id); err != nil {
		return "", err
	}
	normPrefix := strings.ToLower(strings.TrimSpace(shaPrefix))
	if !reValidSHAPrefix.MatchString(normPrefix) {
		return "", fmt.Errorf("sha256 prefix required (minimum 8 lowercase hex characters, got %q)", shaPrefix)
	}

	pendingDir := filepath.Join(vaultDir, "memory", "pending")
	pendingPath := filepath.Join(pendingDir, id+".json")
	data, err := os.ReadFile(pendingPath)
	if err != nil {
		return "", fmt.Errorf("read proposal %s: %w", id, err)
	}
	var prop Proposal
	if err := json.Unmarshal(data, &prop); err != nil {
		return "", err
	}
	if prop.ID != id {
		return "", fmt.Errorf("proposal ID mismatch: file=%s json=%s", id, prop.ID)
	}
	now := time.Now()
	if prop.IsExpired(now) {
		_ = os.Remove(pendingPath)
		cleanupPendingArtifacts(vaultDir, prop)
		prop.Status = "expired"
		appendIntervention(vaultDir, InterventionRecord{
			Timestamp: now.Format(time.RFC3339),
			Decision:  "expired",
			Proposal:  prop,
			Error:     "attempted approval after TTL expiration",
		})
		return "", fmt.Errorf("proposal %s expired at %s; re-stage with ./bin/hq propose", id, prop.ExpiresAt)
	}
	if prop.ActionType == "voice_call" {
		if err := validateVoiceCallCommandArgv(prop.CommandArgv, strings.TrimSpace(prop.PayloadSHA256) != ""); err != nil {
			return "", fmt.Errorf("proposal %s rejected: %w", id, err)
		}
	}
	if err := VerifyProposalHash(prop); err != nil {
		return "", err
	}
	if !strings.HasPrefix(strings.ToLower(prop.SHA256), normPrefix) {
		return "", fmt.Errorf("sha256 prefix mismatch: got %s, expected prefix of %s", normPrefix, prop.SHA256)
	}

	// Atomically claim the pending file prior to execution to prevent concurrent double-approval races.
	claimPath := filepath.Join(pendingDir, ".executing-"+id+".json")
	if err := os.Rename(pendingPath, claimPath); err != nil {
		return "", fmt.Errorf("claim proposal %s (already approved or removed): %w", id, err)
	}
	defer func() {
		_ = os.Remove(claimPath)
		removePayloadArtifact(vaultDir, prop.ID)
	}()
	removeIdemMarker(vaultDir, prop.IdempotencyKey)
	CleanupApprovalArtifacts(vaultDir, prop.ID)

	var verifiedPayload []byte
	needsPayloadPipe := false
	for _, a := range prop.CommandArgv {
		if strings.Contains(a, "{{payload_file}}") {
			needsPayloadPipe = true
			break
		}
	}
	if needsPayloadPipe {
		if strings.TrimSpace(prop.PayloadSHA256) == "" {
			return "", fmt.Errorf("proposal %s uses {{payload_file}} without payloadSha256", id)
		}
		pPath := payloadFilePath(vaultDir, prop.ID)
		st, lErr := os.Lstat(pPath)
		if lErr != nil || st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return "", fmt.Errorf("proposal %s payload artifact missing or irregular: %v", id, lErr)
		}
		rawPay, rErr := os.ReadFile(pPath)
		if rErr != nil {
			return "", fmt.Errorf("read proposal %s payload: %w", id, rErr)
		}
		sum := sha256.Sum256(rawPay)
		if hex.EncodeToString(sum[:]) != strings.ToLower(strings.TrimSpace(prop.PayloadSHA256)) {
			return "", fmt.Errorf("proposal %s payload SHA-256 mismatch (tampered on disk)", id)
		}
		verifiedPayload = rawPay
		_ = os.Remove(pPath) // Delete from disk before spawning subprocess; pass solely via /dev/fd/3 pipe
	}

	if RegisteredApplyPrecondition != nil {
		if preErr := RegisteredApplyPrecondition(vaultDir, prop); preErr != nil {
			prop.Status = "stale_conflict"
			appendIntervention(vaultDir, InterventionRecord{
				Timestamp: now.Format(time.RFC3339),
				Decision:  "stale_conflict",
				Proposal:  prop,
				Error:     preErr.Error(),
			})
			return "", fmt.Errorf("proposal %s blocked by apply precondition: %w", id, preErr)
		}
	}

	execCtx, cancelExec := context.WithTimeout(context.Background(), defaultApprovalExecTimeout)
	defer cancelExec()

	var cmd *exec.Cmd
	var pipeReader *os.File
	if len(prop.CommandArgv) > 0 && strings.TrimSpace(prop.CommandArgv[0]) != "" {
		argv := append([]string(nil), prop.CommandArgv...)
		if needsPayloadPipe {
			pr, pw, pErr := os.Pipe()
			if pErr != nil {
				return "", fmt.Errorf("open payload pipe for %s: %w", id, pErr)
			}
			pipeReader = pr
			payloadCopy := verifiedPayload
			go func() {
				_, _ = pw.Write(payloadCopy)
				_ = pw.Close()
			}()
			for i := range argv {
				argv[i] = strings.ReplaceAll(argv[i], "{{payload_file}}", "/dev/fd/3")
			}
		}
		cmd = exec.CommandContext(execCtx, argv[0], argv[1:]...)
		if pipeReader != nil {
			cmd.ExtraFiles = []*os.File{pipeReader}
		}
	} else {
		cmd = exec.CommandContext(execCtx, "sh", "-c", prop.Command)
	}
	if prop.WorkDir != "" {
		cmd.Dir = prop.WorkDir
	}
	cmd.Env = SanitizedApprovalEnv(vaultDir)
	if shouldMintWorkspaceExecCap(prop) {
		execID, execTok, execCapPath, capErr := mintWorkspaceExecCap(vaultDir, prop, defaultApprovalExecTimeout+30*time.Second)
		if capErr != nil {
			if pipeReader != nil {
				_ = pipeReader.Close()
			}
			return "", fmt.Errorf("mint workspace execution capability for %s: %w", id, capErr)
		}
		defer func() { _ = os.Remove(execCapPath) }()
		cmd.Env = append(cmd.Env, "HQ_APPROVAL_EXEC_ID="+execID, "HQ_APPROVAL_EXEC_TOKEN="+execTok)
	}

	outBytes, execErr := cmd.CombinedOutput()
	if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
		execErr = fmt.Errorf("command timed out after %s: %w", defaultApprovalExecTimeout, execCtx.Err())
	}
	if pipeReader != nil {
		_ = pipeReader.Close()
	}
	cleanupForwardTempDir(prop)
	output := string(outBytes)

	prop.Status = "approved"
	rec := InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  "approved",
		Proposal:  prop,
		Output:    output,
	}
	if execErr != nil {
		rec.Error = execErr.Error()
	}
	appendIntervention(vaultDir, rec)

	if prop.ResumeOnDecide && strings.TrimSpace(prop.ConversationID) != "" {
		enqueueApprovalDecisionEvent(vaultDir, prop, "approved", output, execErr, now)
	}
	return output, execErr
}

// RejectOptions configures rejection reason and optional suppression of LLM resumption events (`--dismiss` / `--no-resume`).
type RejectOptions struct {
	Reason         string
	SuppressResume bool
}

// RejectProposalWithOptions removes the proposal from pending/, logs the rejection to interventions.jsonl,
// and optionally suppresses LLM resumption (`SuppressResume: true` for `--dismiss` / `--no-resume` / UI dismiss).
func RejectProposalWithOptions(vaultDir, id string, opts RejectOptions) error {
	id = strings.TrimSpace(id)
	if err := ValidateProposalID(id); err != nil {
		return err
	}
	pendingPath := filepath.Join(vaultDir, "memory", "pending", id+".json")
	data, err := os.ReadFile(pendingPath)
	if err != nil {
		return fmt.Errorf("read proposal %s: %w", id, err)
	}
	var prop Proposal
	if err := json.Unmarshal(data, &prop); err != nil {
		return err
	}
	now := time.Now()
	prop.Status = "rejected"
	_ = os.Remove(pendingPath)
	cleanupPendingArtifacts(vaultDir, prop)

	reason := opts.Reason
	if strings.TrimSpace(reason) == "" {
		reason = DefaultRejectReason
	}
	rec := InterventionRecord{
		Timestamp: now.Format(time.RFC3339),
		Decision:  "rejected",
		Dismissed: opts.SuppressResume,
		Proposal:  prop,
		Output:    reason,
	}
	appendIntervention(vaultDir, rec)

	if !opts.SuppressResume {
		trimmedReason := strings.TrimSpace(reason)
		hasCustomSteering := trimmedReason != "" && !strings.EqualFold(trimmedReason, DefaultRejectReason)
		if strings.TrimSpace(prop.ConversationID) != "" && (prop.ResumeOnDecide || hasCustomSteering) {
			enqueueApprovalDecisionEvent(vaultDir, prop, "rejected", trimmedReason, nil, now)
		}
	}
	return nil
}

func enqueueApprovalDecisionEvent(vaultDir string, prop Proposal, decision, detail string, execErr error, now time.Time) {
	convID := strings.TrimSpace(prop.ConversationID)
	if convID == "" {
		return
	}
	snippet := strings.TrimSpace(detail)
	if runes := []rune(snippet); len(runes) > 600 {
		snippet = string(runes[:600]) + "..."
	}
	var prompt strings.Builder
	if decision == "approved" {
		prompt.WriteString(fmt.Sprintf("[Deferred Proposal Approved & Executed: `%s` (%s)]\n", prop.ID, prop.ActionType))
		prompt.WriteString(fmt.Sprintf("- Summary: %s\n", prop.Summary))
		if execErr != nil {
			prompt.WriteString(fmt.Sprintf("- Execution Error: %v\n", execErr))
		} else {
			prompt.WriteString("- Execution Status: succeeded\n")
		}
		if snippet != "" {
			prompt.WriteString(fmt.Sprintf("- Output:\n```\n%s\n```\n", snippet))
		}
		if prop.ContinuationNote != "" {
			prompt.WriteString(fmt.Sprintf("- Next Continuation Step: %s\n", prop.ContinuationNote))
		}
	} else {
		prompt.WriteString(fmt.Sprintf("[Deferred Proposal Rejected by User: `%s` (%s)]\n", prop.ID, prop.ActionType))
		prompt.WriteString(fmt.Sprintf("- Original Summary: %s\n", prop.Summary))
		if snippet != "" {
			prompt.WriteString(fmt.Sprintf("- User Steering / Rejection Feedback: %q\n", snippet))
			prompt.WriteString("\nRevise the draft/action according to the user's feedback above and stage an updated proposal via `hq propose` if still appropriate.")
		} else if prop.ContinuationNote != "" {
			prompt.WriteString(fmt.Sprintf("- Continuation Note: %s\n", prop.ContinuationNote))
		}
	}

	decisionLabel := "Rejected"
	if decision == "approved" {
		decisionLabel = "Approved"
	}
	_, _, _ = events.Enqueue(vaultDir, events.Event{
		Source:    "approval_decided",
		DedupKey:  fmt.Sprintf("approval_decided:%s:%s", prop.ID, decision),
		ScopeKey:  "session:" + convID,
		SessionID: convID,
		Skill:     prop.OriginSkill,
		Title:     fmt.Sprintf("[Approval %s] %s", decisionLabel, prop.ID),
		Prompt:    strings.TrimSpace(prompt.String()),
		Metadata: map[string]string{
			"proposal_id": prop.ID,
			"decision":    decision,
			"action_type": prop.ActionType,
		},
	}, now)
}

func appendIntervention(vaultDir string, rec InterventionRecord) {
	logPath := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_ = store.AppendLineNoFollow(logPath, append(line, '\n'), 0o600)
}

// LoadInterventions reads intervention audit records from local/memory/interventions.jsonl.
func LoadInterventions(vaultDir string) ([]InterventionRecord, error) {
	p := filepath.Join(vaultDir, "memory", "interventions.jsonl")
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	var out []InterventionRecord
	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	scanner.Buffer(buf, 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec InterventionRecord
		if json.Unmarshal([]byte(line), &rec) == nil {
			out = append(out, rec)
		}
	}
	return out, scanner.Err()
}

func cleanupForwardTempDir(prop Proposal) {
	if prop.Metadata == nil {
		return
	}
	raw := strings.TrimSpace(prop.Metadata["forwardTempDir"])
	if raw == "" {
		return
	}
	cleaned := filepath.Clean(raw)
	if !strings.HasPrefix(filepath.Base(cleaned), "hq-gmail-forward-") {
		return
	}
	if filepath.Dir(cleaned) != filepath.Clean(os.TempDir()) {
		return
	}
	_ = os.RemoveAll(cleaned)
}
