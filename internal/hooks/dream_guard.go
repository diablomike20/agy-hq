package hooks

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/kernel"
	"github.com/zjshen14/agy-hq/internal/vault"
)

// dreamMemoryWriteDenial enforces RFC-0033 DC-1 and sleep-consolidate write confinement:
//   - Unattended [Auto] sessions (and descendants) may write USER.md, MEMORY.md,
//     memory/topics/**, or memory/entities/** ONLY while holding the active dream run.
//   - `[Auto]` `sleep-consolidate` sessions may ONLY write MEMORY.md, memory/topics/**,
//     memory/entities/**, or their own ArtifactDirectoryPath (preventing repo/code tampering).
//   - Interactive sessions remain unrestricted.
func dreamMemoryWriteDenial(vaultDir, canonVault, canonPath string, payload ToolCallPayload, ctx *preToolSessionCtx) (string, bool) {
	if !ctx.isUnattendedOrDescendant() || canonVault == "" || canonPath == "" {
		return "", false
	}
	isDreamEditableTarget := canonPath == filepath.Join(canonVault, "MEMORY.md") ||
		pathHasPrefix(canonPath, filepath.Join(canonVault, "memory", "topics")) ||
		pathHasPrefix(canonPath, filepath.Join(canonVault, "memory", "entities"))
	isUserProfile := canonPath == filepath.Join(canonVault, "USER.md")

	if kernel.IsSleepConsolidateAutoAttempt(vaultDir, payload.ConversationID) {
		inOwnArtifact := false
		if artDir := strings.TrimSpace(payload.ArtifactDirectoryPath); artDir != "" {
			canonArt := canonicalizeHookPath(vaultDir, artDir)
			inOwnArtifact = canonArt != "" && pathHasPrefix(canonPath, canonArt)
		}
		if !isDreamEditableTarget && !inOwnArtifact {
			return "Blocked by agy-hq sleep-consolidate write confinement: nightly consolidation workers may only edit MEMORY.md, memory/topics/, memory/entities/, or their own scratch artifact directory.", true
		}
	}

	if isUserProfile {
		return "Blocked by agy-hq Memory Integrity policy: unattended [Auto] sessions cannot directly overwrite USER.md.", true
	}
	if !isDreamEditableTarget {
		return "", false
	}
	if _, isHolder := vault.IsDreamRunHolder(vaultDir, payload.ConversationID); isHolder {
		_ = vault.TouchDreamRunHeartbeat(vaultDir, payload.ConversationID, time.Now().UTC())
		return "", false
	}
	return "Blocked by agy-hq Dream Run Single-Committer policy (DREAM_NOT_HOLDER): unattended [Auto] sessions cannot edit MEMORY.md, memory/topics/, or memory/entities/ without holding the active dream run (`hq memory dream begin --json`).", true
}
