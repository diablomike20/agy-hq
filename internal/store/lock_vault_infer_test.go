package store

import (
	"path/filepath"
	"testing"
)

func TestInferVaultDirFromLockPathUsesLastSegment(t *testing.T) {
	cases := []struct {
		lockPath string
		want     string
	}{
		{
			lockPath: "/tmp/example/private/hq-vault/memory/tasks.lock",
			want:     filepath.FromSlash("/tmp/example/private/hq-vault"),
		},
		{
			lockPath: "/tmp/memory/nested/vault/private/approvals.lock",
			want:     filepath.FromSlash("/tmp/memory/nested/vault"),
		},
		{
			lockPath: "/tmp/vault/living_spaces/hq-console/space.lock",
			want:     filepath.FromSlash("/tmp/vault"),
		},
		{
			lockPath: "/tmp/unrelated/file.lock",
			want:     "",
		},
	}
	for _, tc := range cases {
		if got := inferVaultDirFromLockPath(tc.lockPath); got != tc.want {
			t.Fatalf("inferVaultDirFromLockPath(%q) = %q, want %q", tc.lockPath, got, tc.want)
		}
	}
}
