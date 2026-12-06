package voice

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/zjshen14/agy-hq/internal/approvals"
	"github.com/zjshen14/agy-hq/internal/extension"
	"github.com/zjshen14/agy-hq/internal/store"
	"github.com/zjshen14/agy-hq/templates"
)

const (
	ContinuityTrustSourceID = "voice:macos-continuity"
	ContinuityBundleName    = "HQContinuityHelper.app"
	ContinuityCertName      = "agy-hq-continuity-local"
)

// ContinuityBundlePath returns the canonical in-place helper bundle path under <vault>/private/voice/bin/.
func ContinuityBundlePath(vaultDir string) string {
	return filepath.Join(VoicePrivateDir(vaultDir), "bin", ContinuityBundleName)
}

// ContinuityExecutablePath returns the Mach-O executable inside HQContinuityHelper.app.
func ContinuityExecutablePath(vaultDir string) string {
	return filepath.Join(ContinuityBundlePath(vaultDir), "Contents", "MacOS", "HQContinuityHelper")
}

// BuildAndStageContinuityHelper compiles the embedded Swift source from //go:embed into
// <vault>/private/voice/bin/HQContinuityHelper.app (never reading mutable workspace files),
// signs it in place, hashes every file inside the bundle, and stages an `extension_trust`
// proposal so `private/trust.json` is only updated after human approval (VC-4).
func BuildAndStageContinuityHelper(vaultDir, convID string) (approvals.Proposal, extension.TrustBundle, string, error) {
	if runtime.GOOS != "darwin" {
		return approvals.Proposal{}, extension.TrustBundle{}, "", errors.New("macos-continuity helper compilation is only supported on macOS (darwin)")
	}
	swiftSrc, err := templates.FS.ReadFile("voice/macos-continuity/main.swift")
	if err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", fmt.Errorf("read embedded continuity swift source: %w", err)
	}
	plistSrc, err := templates.FS.ReadFile("voice/macos-continuity/Info.plist")
	if err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", fmt.Errorf("read embedded continuity Info.plist: %w", err)
	}

	binDir := filepath.Join(VoicePrivateDir(vaultDir), "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}
	bundlePath := ContinuityBundlePath(vaultDir)
	contentsDir := filepath.Join(bundlePath, "Contents")
	macOSDir := filepath.Join(contentsDir, "MacOS")
	_ = os.RemoveAll(bundlePath)
	if err := os.MkdirAll(macOSDir, 0o700); err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}
	if err := store.WriteAtomic(filepath.Join(contentsDir, "Info.plist"), plistSrc, 0o600); err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}

	tmpSrcDir, err := os.MkdirTemp("", "hq-continuity-build-*")
	if err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}
	defer os.RemoveAll(tmpSrcDir)
	srcFile := filepath.Join(tmpSrcDir, "main.swift")
	if err := os.WriteFile(srcFile, swiftSrc, 0o600); err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}

	exePath := ContinuityExecutablePath(vaultDir)
	cmd := exec.Command("/usr/bin/xcrun", "swiftc", "-O",
		"-framework", "CoreAudio",
		"-framework", "AudioToolbox",
		"-framework", "AVFoundation",
		"-framework", "ApplicationServices",
		"-framework", "AppKit",
		srcFile, "-o", exePath,
	)
	cmd.Env = approvals.SanitizedApprovalEnv(vaultDir)
	if out, cErr := cmd.CombinedOutput(); cErr != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", fmt.Errorf("swiftc compile HQContinuityHelper failed: %v\n%s", cErr, strings.TrimSpace(string(out)))
	}
	if err := os.Chmod(exePath, 0o700); err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}

	// Sign with persistent local Keychain identity (auto-provisioning a self-signed code-signing
	// cert in the user's login keychain if none exists so macOS TCC survives rebuilds); fall back
	// to ad-hoc "-" only if Keychain provisioning/trust is declined or unavailable.
	signID, signNote := ensureContinuityCodeSigningIdentity(vaultDir)
	signCmd := exec.Command("/usr/bin/codesign", "--force", "--deep",
		"--identifier", "com.agyhq.continuity-helper",
		"--sign", signID, bundlePath)
	signCmd.Env = approvals.SanitizedApprovalEnv(vaultDir)
	if out, sErr := signCmd.CombinedOutput(); sErr != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", fmt.Errorf("codesign HQContinuityHelper.app failed: %v\n%s", sErr, strings.TrimSpace(string(out)))
	}

	return StageBundleTrustProposal(vaultDir, bundlePath, convID, signNote)
}

// generateLocalCodeSigningCertPEM creates a pure-Go self-signed 2048-bit RSA X.509 v3
// Code Signing certificate & PKCS#1 private key suitable for macOS Keychain `codesign`.
func generateLocalCodeSigningCertPEM(commonName string) (certPEM, keyPEM []byte, err error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("generate RSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("generate serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"agy-hq Local Code Signing"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("create self-signed certificate: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)})
	return certPEM, keyPEM, nil
}

func hasValidCodeSigningIdentity(name string) bool {
	out, err := exec.Command("/usr/bin/security", "find-identity", "-v", "-p", "codesigning").Output()
	return err == nil && strings.Contains(string(out), name)
}

func resolveLoginKeychainPath() string {
	if out, err := exec.Command("/usr/bin/security", "default-keychain", "-d", "user").Output(); err == nil {
		p := strings.TrimSpace(string(out))
		p = strings.Trim(p, `"`)
		if p != "" {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	}
	return "login.keychain-db"
}

func ensureContinuityCodeSigningIdentity(vaultDir string) (string, string) {
	if hasValidCodeSigningIdentity(ContinuityCertName) {
		return ContinuityCertName, "signed with persistent Keychain identity '" + ContinuityCertName + "'"
	}
	if os.Getenv("HQ_SKIP_KEYCHAIN_CERT_CREATE") == "1" {
		return "-", "ad-hoc signed (HQ_SKIP_KEYCHAIN_CERT_CREATE=1)"
	}

	certPEM, keyPEM, err := generateLocalCodeSigningCertPEM(ContinuityCertName)
	if err != nil {
		return "-", fmt.Sprintf("ad-hoc signed (cert generation failed: %v)", err)
	}
	tmpDir, err := os.MkdirTemp("", "hq-continuity-cert-*")
	if err != nil {
		return "-", fmt.Sprintf("ad-hoc signed (temp dir failed: %v)", err)
	}
	defer os.RemoveAll(tmpDir)

	certPath := filepath.Join(tmpDir, "cert.pem")
	keyPath := filepath.Join(tmpDir, "key.pem")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return "-", fmt.Sprintf("ad-hoc signed (write cert failed: %v)", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return "-", fmt.Sprintf("ad-hoc signed (write key failed: %v)", err)
	}

	keychain := resolveLoginKeychainPath()
	// Import private key scoped strictly to /usr/bin/codesign and /usr/bin/security (never -A).
	impKey := exec.Command("/usr/bin/security", "import", keyPath,
		"-k", keychain, "-t", "priv", "-f", "openssl",
		"-T", "/usr/bin/codesign", "-T", "/usr/bin/security")
	if out, kErr := impKey.CombinedOutput(); kErr != nil {
		return "-", fmt.Sprintf("ad-hoc signed (keychain key import failed: %v %s)", kErr, strings.TrimSpace(string(out)))
	}
	impCert := exec.Command("/usr/bin/security", "import", certPath,
		"-k", keychain, "-t", "cert", "-f", "openssl")
	if out, cErr := impCert.CombinedOutput(); cErr != nil {
		return "-", fmt.Sprintf("ad-hoc signed (keychain cert import failed: %v %s)", cErr, strings.TrimSpace(string(out)))
	}
	// Trust the self-signed certificate strictly for Code Signing in the user trust store.
	trustCmd := exec.Command("/usr/bin/security", "add-trusted-cert",
		"-r", "trustRoot", "-p", "codeSign", "-k", keychain, certPath)
	if out, tErr := trustCmd.CombinedOutput(); tErr != nil {
		return "-", fmt.Sprintf("ad-hoc signed (trust cert declined/failed: %v %s — re-run `hq call setup` to enable persistent TCC)", tErr, strings.TrimSpace(string(out)))
	}
	if hasValidCodeSigningIdentity(ContinuityCertName) {
		return ContinuityCertName, "provisioned & signed with persistent Keychain identity '" + ContinuityCertName + "'"
	}
	return "-", "ad-hoc signed (Keychain identity '" + ContinuityCertName + "' not yet valid for codesigning)"
}

func inspectBundleSigningStatus(bundlePath string) (persistent bool, summary string) {
	out, err := exec.Command("/usr/bin/codesign", "-dvv", bundlePath).CombinedOutput()
	if err != nil {
		return false, fmt.Sprintf("codesign inspect failed: %v", err)
	}
	text := string(out)
	if strings.Contains(text, "Signature=adhoc") {
		return false, "ad-hoc signed — rebuilds reset macOS TCC grants; run `hq call setup` to provision persistent '" + ContinuityCertName + "' Keychain cert"
	}
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Authority=") {
			auth := strings.TrimSpace(strings.TrimPrefix(line, "Authority="))
			if auth != "" {
				return true, fmt.Sprintf("signed with persistent Keychain identity '%s' (TCC survives rebuilds)", auth)
			}
		}
	}
	return true, "signed with non-adhoc identity"
}

// RequestContinuityAccessibilityPrompt launches the verified HQContinuityHelper.app in the
// background with `--prompt-ax` so macOS registers com.agyhq.continuity-helper in
// System Settings -> Privacy & Security -> Accessibility.
func RequestContinuityAccessibilityPrompt(vaultDir string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("macos-continuity accessibility prompt is only supported on macOS (darwin)")
	}
	bundlePath := ContinuityBundlePath(vaultDir)
	if err := VerifyTrustedAppBundle(vaultDir, bundlePath); err != nil {
		return err
	}
	cmd := exec.Command("/usr/bin/open", "-g", "-j", "-W", "-n", "-a", bundlePath, "--args", "--prompt-ax")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("prompt accessibility for HQContinuityHelper.app: %v (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// StageBundleTrustProposal hashes every file inside bundlePath in place and stages an
// approval-bound `extension_trust` proposal for SourceID "voice:macos-continuity".
func StageBundleTrustProposal(vaultDir, bundlePath, convID, signNote string) (approvals.Proposal, extension.TrustBundle, string, error) {
	files, canonRoot, err := hashBundleFilesInPlace(bundlePath)
	if err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}
	target := extension.TrustedTarget{
		SourceID:      ContinuityTrustSourceID,
		CanonicalRoot: canonRoot,
		Version:       "1.0.0",
		Files:         files,
	}
	summaryLines := []string{
		fmt.Sprintf("Target: %s (%s)", ContinuityTrustSourceID, bundlePath),
		fmt.Sprintf("Pinned files: %d", len(files)),
	}
	if strings.TrimSpace(signNote) != "" {
		summaryLines = append(summaryLines, "Signing: "+signNote)
	}
	bundle := extension.TrustBundle{
		SchemaVersion: extension.TrustSchemaVersion,
		Target:        target,
		SummaryLines:  summaryLines,
	}
	payloadBytes, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return approvals.Proposal{}, extension.TrustBundle{}, "", err
	}
	exe := extension.ResolveSelfHQExecutable()
	prop, err := approvals.CreateWithOptions(vaultDir, approvals.CreateOptions{
		ActionType:     "extension_trust",
		Summary:        fmt.Sprintf("Trust %s bundle (%d file(s)) in private/trust.json", ContinuityTrustSourceID, len(files)),
		CommandArgv:    []string{exe, "extension", "apply-trust", "--payload-file={{payload_file}}"},
		ConversationID: convID,
		PayloadBytes:   append(payloadBytes, '\n'),
		Metadata: map[string]string{
			"sourceId":     ContinuityTrustSourceID,
			"bodyPreview":  strings.Join(summaryLines, "\n"),
			"draftPayload": string(payloadBytes),
		},
	})
	return prop, bundle, signNote, err
}

// VerifyTrustedAppBundle verifies every regular file inside bundlePath in place using
// store.OpenReadNoFollow against <vault>/private/trust.json (VC-4), rejecting unexpected
// extra files, symlinks, or tampered bytes, plus running `codesign --verify --deep --strict` on macOS.
func VerifyTrustedAppBundle(vaultDir, bundlePath string) error {
	reg, err := extension.LoadTrustRegistry(vaultDir)
	if err != nil {
		return fmt.Errorf("load trust registry: %w", err)
	}
	target, ok := reg.Targets[ContinuityTrustSourceID]
	if !ok {
		return fmt.Errorf("helper bundle %s is not trusted in private/trust.json; run `hq call setup --transport=macos-continuity` and approve trust", ContinuityTrustSourceID)
	}
	files, canonRoot, err := hashBundleFilesInPlace(bundlePath)
	if err != nil {
		return fmt.Errorf("inspect helper bundle %s: %w", bundlePath, err)
	}
	if canonRoot != target.CanonicalRoot {
		return fmt.Errorf("helper bundle canonical root mismatch (%s != %s)", canonRoot, target.CanonicalRoot)
	}
	if len(files) != len(target.Files) {
		return fmt.Errorf("helper bundle file count mismatch (%d != %d pinned)", len(files), len(target.Files))
	}
	for rel, expected := range target.Files {
		got, exists := files[rel]
		if !exists {
			return fmt.Errorf("helper bundle missing pinned file %s", rel)
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			return fmt.Errorf("helper bundle SHA-256 mismatch on %s", rel)
		}
	}
	if runtime.GOOS == "darwin" {
		cmd := exec.Command("/usr/bin/codesign", "--verify", "--deep", "--strict", bundlePath)
		if out, cErr := cmd.CombinedOutput(); cErr != nil {
			return fmt.Errorf("codesign verification failed on %s: %v (%s)", bundlePath, cErr, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func hashBundleFilesInPlace(bundlePath string) (map[string]string, string, error) {
	abs, err := filepath.Abs(strings.TrimSpace(bundlePath))
	if err != nil {
		return nil, "", err
	}
	canon, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, "", err
	}
	canon = filepath.Clean(canon)
	files := make(map[string]string)
	err = filepath.WalkDir(canon, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if d.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("symlink prohibited inside trusted app bundle: %s", p)
		}
		if d.IsDir() {
			return nil
		}
		rel, rErr := filepath.Rel(canon, p)
		if rErr != nil {
			return rErr
		}
		f, oErr := store.OpenReadNoFollow(p)
		if oErr != nil {
			return oErr
		}
		h := sha256.New()
		_, cErr := io.Copy(h, f)
		_ = f.Close()
		if cErr != nil {
			return cErr
		}
		files[filepath.ToSlash(rel)] = hex.EncodeToString(h.Sum(nil))
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	if len(files) == 0 {
		return nil, "", fmt.Errorf("empty helper bundle %s", canon)
	}
	return files, canon, nil
}

// DoctorCheck represents a single preflight check returned by `hq call doctor`.
type DoctorCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"` // "PASS", "WARN", "FAIL"
	Detail string `json:"detail"`
}

// ContinuityProbeReport is the JSON output returned by HQContinuityHelper.app --doctor / --onboard.
type ContinuityProbeReport struct {
	BundleID            string `json:"bundleId"`
	MicGranted          bool   `json:"micGranted"`
	AXTrusted           bool   `json:"axTrusted"`
	AudioCaptureGranted bool   `json:"audioCaptureGranted"`
	AudioCaptureDetail  string `json:"audioCaptureDetail,omitempty"`
	BlackHole2chFound   bool   `json:"blackHole2chFound"`
	DefaultInputBusy    bool   `json:"defaultInputBusy"`
	DefaultInputUID     string `json:"defaultInputUid"`
}

// CheckDoctorAllPassed returns true when every doctor check is PASS (no FAIL or WARN).
func CheckDoctorAllPassed(checks []DoctorCheck) bool {
	if len(checks) == 0 {
		return false
	}
	for _, c := range checks {
		if c.Status != "PASS" {
			return false
		}
	}
	return true
}

// RunContinuityOnboardProbe launches HQContinuityHelper.app through LaunchServices with `--onboard`
// to trigger macOS Microphone, System Audio Recording, and Accessibility TCC registrations under
// `com.agyhq.continuity-helper` and return the live probe report.
func RunContinuityOnboardProbe(vaultDir string) (ContinuityProbeReport, error) {
	if runtime.GOOS != "darwin" {
		return ContinuityProbeReport{}, errors.New("macos-continuity onboarding is only supported on macOS (darwin)")
	}
	bundlePath := ContinuityBundlePath(vaultDir)
	if err := VerifyTrustedAppBundle(vaultDir, bundlePath); err != nil {
		return ContinuityProbeReport{}, err
	}
	raw, err := runContinuityHelperProbe(bundlePath, "--onboard")
	if err != nil {
		return ContinuityProbeReport{}, err
	}
	var rep ContinuityProbeReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		return ContinuityProbeReport{}, fmt.Errorf("decode helper onboard report: %w", err)
	}
	return rep, nil
}

// RunDoctor checks transport readiness, bundle trust, orphaned mic state, and config health.
func RunDoctor(vaultDir, transportName string, repair bool) []DoctorCheck {
	var checks []DoctorCheck
	cfg, err := LoadConfig(vaultDir)
	if err != nil {
		checks = append(checks, DoctorCheck{Name: "voice_config", Status: "FAIL", Detail: err.Error()})
		return checks
	}
	if strings.TrimSpace(transportName) == "" {
		transportName = cfg.DefaultTransport
	}
	if strings.TrimSpace(cfg.GeminiAPIKey) == "" {
		checks = append(checks, DoctorCheck{Name: "gemini_api_key", Status: "FAIL", Detail: "missing Paid-Tier Gemini API key; run `hq call setup`"})
	} else {
		checks = append(checks, DoctorCheck{Name: "gemini_api_key", Status: "PASS", Detail: "configured in private/voice/config.json (0600)"})
	}

	// Reap orphaned calls and check mic_restore.json crash recovery.
	if repair {
		if reaped, rErr := ReapOrphanCalls(nil, vaultDir); rErr == nil && reaped > 0 {
			checks = append(checks, DoctorCheck{Name: "orphan_calls", Status: "PASS", Detail: fmt.Sprintf("reaped %d orphaned call lease(s)", reaped)})
		}
	}
	if raw, mErr := os.ReadFile(MicRestorePath(vaultDir)); mErr == nil {
		var mr MicRestoreRecord
		if json.Unmarshal(raw, &mr) == nil && mr.PrevInputUID != "" && !pidAlive(mr.WorkerPID) {
			if repair && runtime.GOOS == "darwin" {
				if vErr := VerifyTrustedAppBundle(vaultDir, ContinuityBundlePath(vaultDir)); vErr == nil {
					_ = exec.Command("/usr/bin/open", "-g", "-j", "-W", "-n", "-a", ContinuityBundlePath(vaultDir),
						"--args", "--restore-mic="+mr.PrevInputUID).Run()
				}
				_ = os.Remove(MicRestorePath(vaultDir))
				checks = append(checks, DoctorCheck{Name: "mic_restore", Status: "PASS", Detail: fmt.Sprintf("repaired stale mic_restore.json -> %s", mr.PrevInputUID)})
			} else {
				checks = append(checks, DoctorCheck{Name: "mic_restore", Status: "WARN", Detail: fmt.Sprintf("stale mic_restore.json (prev=%s); run `hq call doctor --repair`", mr.PrevInputUID)})
			}
		}
	} else {
		checks = append(checks, DoctorCheck{Name: "mic_restore", Status: "PASS", Detail: "no orphaned microphone state"})
	}

	switch strings.ToLower(strings.TrimSpace(transportName)) {
	case "macos-continuity":
		bundlePath := ContinuityBundlePath(vaultDir)
		if vErr := VerifyTrustedAppBundle(vaultDir, bundlePath); vErr != nil {
			checks = append(checks, DoctorCheck{Name: "continuity_bundle_trust", Status: "FAIL", Detail: vErr.Error()})
		} else {
			checks = append(checks, DoctorCheck{Name: "continuity_bundle_trust", Status: "PASS", Detail: "SHA-256 + codesign verified in place"})
			if runtime.GOOS == "darwin" {
				if persistent, signSummary := inspectBundleSigningStatus(bundlePath); persistent {
					checks = append(checks, DoctorCheck{Name: "continuity_signing", Status: "PASS", Detail: signSummary})
				} else {
					checks = append(checks, DoctorCheck{Name: "continuity_signing", Status: "WARN", Detail: signSummary})
				}
				out, dErr := runContinuityHelperProbe(bundlePath, "--doctor")
				if dErr != nil {
					checks = append(checks, DoctorCheck{Name: "continuity_helper_probe", Status: "FAIL", Detail: dErr.Error()})
				} else {
					var rep ContinuityProbeReport
					if json.Unmarshal(out, &rep) == nil {
						if rep.BlackHole2chFound {
							checks = append(checks, DoctorCheck{Name: "blackhole_2ch", Status: "PASS", Detail: "BlackHole2ch_UID audio device detected"})
						} else {
							checks = append(checks, DoctorCheck{Name: "blackhole_2ch", Status: "FAIL", Detail: "BlackHole 2ch not installed (`brew install blackhole-2ch && sudo killall coreaudiod`)"})
						}
						if rep.MicGranted {
							checks = append(checks, DoctorCheck{Name: "continuity_mic_tcc", Status: "PASS", Detail: "Microphone TCC authorized for com.agyhq.continuity-helper"})
						} else {
							checks = append(checks, DoctorCheck{Name: "continuity_mic_tcc", Status: "WARN", Detail: "Microphone permission not yet granted to HQContinuityHelper.app; run `hq call setup`"})
						}
						if rep.AudioCaptureGranted {
							detail := rep.AudioCaptureDetail
							if detail == "" {
								detail = "AudioHardwareCreateProcessTap live capture verified"
							}
							checks = append(checks, DoctorCheck{Name: "system_audio_capture", Status: "PASS", Detail: detail})
						} else {
							detail := rep.AudioCaptureDetail
							if detail == "" {
								detail = "grant System Audio Recording Only to HQContinuityHelper.app in System Settings -> Privacy & Security -> Screen & System Audio Recording"
							}
							checks = append(checks, DoctorCheck{Name: "system_audio_capture", Status: "FAIL", Detail: detail})
						}
						if rep.AXTrusted {
							checks = append(checks, DoctorCheck{Name: "continuity_ax_tcc", Status: "PASS", Detail: "AXIsProcessTrusted() == true on com.agyhq.continuity-helper (native RFC 2833 DTMF ready)"})
						} else {
							checks = append(checks, DoctorCheck{Name: "continuity_ax_tcc", Status: "WARN", Detail: "grant Accessibility to HQContinuityHelper.app (never Antigravity.app or Terminal.app) for native RFC 2833 DTMF; run `hq call setup`"})
						}
						if rep.DefaultInputBusy {
							checks = append(checks, DoctorCheck{Name: "mic_availability", Status: "WARN", Detail: "default microphone currently in use (" + rep.DefaultInputUID + ")"})
						} else {
							checks = append(checks, DoctorCheck{Name: "mic_availability", Status: "PASS", Detail: "default microphone idle (" + rep.DefaultInputUID + ")"})
						}
					}
				}
			}
		}
	case "twilio-media-streams":
		if cfg.Twilio.AccountSID == "" || cfg.Twilio.AuthToken == "" || cfg.Twilio.FromNumberE164 == "" || cfg.Twilio.PublicBaseURL == "" {
			checks = append(checks, DoctorCheck{Name: "twilio_config", Status: "FAIL", Detail: "twilio accountSid, authToken, fromNumberE164, and publicBaseUrl are required in private/voice/config.json"})
		} else {
			checks = append(checks, DoctorCheck{Name: "twilio_config", Status: "PASS", Detail: fmt.Sprintf("configured from=%s ingress=%s", cfg.Twilio.FromNumberE164, cfg.Twilio.IngressBindAddr)})
		}
	case "loopback-mock":
		checks = append(checks, DoctorCheck{Name: "loopback_mock", Status: "PASS", Detail: "in-memory loopback-mock transport ready"})
	default:
		checks = append(checks, DoctorCheck{Name: "transport", Status: "FAIL", Detail: "unknown transport " + transportName})
	}

	return checks
}

// runContinuityHelperProbe strictly invokes the helper bundle hidden & backgrounded through
// LaunchServices (`/usr/bin/open -g -j -W -n -a ...`) so macOS TCC ALWAYS attributes checks
// to `com.agyhq.continuity-helper` and never falls back to direct execution (B8).
func runContinuityHelperProbe(bundlePath, modeFlag string) ([]byte, error) {
	tmpFile, err := os.CreateTemp("", "hq-continuity-probe-*.json")
	if err != nil {
		return nil, fmt.Errorf("create temp probe file: %w", err)
	}
	tmpPath := tmpFile.Name()
	_ = tmpFile.Close()
	defer func() { _ = os.Remove(tmpPath) }()

	cmd := exec.Command("/usr/bin/open", "-g", "-j", "-W", "-n", "-a", bundlePath,
		"--args", modeFlag, "--doctor-out="+tmpPath)
	if out, runErr := cmd.CombinedOutput(); runErr != nil {
		return nil, fmt.Errorf("launch helper probe (%s) via LaunchServices failed: %v (%s)", modeFlag, runErr, strings.TrimSpace(string(out)))
	}
	data, rErr := os.ReadFile(tmpPath)
	if rErr != nil || len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("helper probe (%s) produced empty report (bundle may need macOS approval or rebuild via `hq call setup`)", modeFlag)
	}
	return data, nil
}
