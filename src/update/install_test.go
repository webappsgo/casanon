package update

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtectReplaceAndFinalizeUpdate(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "casanon")
	staged := filepath.Join(root, "stage", "casanon.new")
	if err := os.MkdirAll(filepath.Dir(staged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("old executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBinary := []byte("new executable")
	if err := os.WriteFile(staged, newBinary, 0o700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(newBinary)
	owner, err := FileOwnerIdentity(staged)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := ProtectStagedBinary(staged, current, hex.EncodeToString(digest[:]), owner)
	if err != nil {
		t.Fatal(err)
	}
	record := PendingRecord{PreviousVersion: "1.0.0", AttemptedVersion: "1.1.0", InstallPath: current, CreatedAt: time.Now().UTC()}
	if err := ReplaceBinary(current, protected, record); err != nil {
		t.Fatal(err)
	}
	installed, err := os.ReadFile(current)
	if err != nil || string(installed) != string(newBinary) {
		t.Fatalf("installed binary = %q, %v", installed, err)
	}
	if err := WriteReadyMarker(filepath.Join(root, "update"), "1.1.0"); err != nil {
		t.Fatal(err)
	}
	recovery, err := PrepareStartup(filepath.Join(root, "update"), current, "1.1.0", "1.1.0")
	if err != nil || !recovery.Finalized || recovery.Pending {
		t.Fatalf("finalization result = %+v, %v", recovery, err)
	}
	if _, err := os.Stat(current + ".previous"); !os.IsNotExist(err) {
		t.Fatalf("previous binary remains after finalization: %v", err)
	}
}

func TestPrepareStartupRollsBackWithoutReadyMarker(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "casanon")
	staged := filepath.Join(root, "stage", "casanon.new")
	if err := os.MkdirAll(filepath.Dir(staged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("old executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	newBinary := []byte("new executable")
	if err := os.WriteFile(staged, newBinary, 0o700); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(newBinary)
	owner, err := FileOwnerIdentity(staged)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := ProtectStagedBinary(staged, current, hex.EncodeToString(digest[:]), owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceBinary(current, protected, PendingRecord{PreviousVersion: "1.0.0", AttemptedVersion: "1.1.0", InstallPath: current}); err != nil {
		t.Fatal(err)
	}
	updateDir := filepath.Join(root, "update")
	recovery, err := PrepareStartup(updateDir, current, "1.1.0", "")
	if err != nil || !recovery.RolledBack || recovery.Pending {
		t.Fatalf("rollback result = %+v, %v", recovery, err)
	}
	restored, err := os.ReadFile(current)
	if err != nil || string(restored) != "old executable" {
		t.Fatalf("restored binary = %q, %v", restored, err)
	}
}

func TestClearingStaleReadyMarkerPreventsPrematureFinalization(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "casanon")
	staged := filepath.Join(root, "stage", "casanon.new")
	updateDir := filepath.Join(root, "update")
	if err := os.MkdirAll(filepath.Dir(staged), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(current, []byte("old executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("new executable"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteReadyMarker(updateDir, "1.1.0"); err != nil {
		t.Fatal(err)
	}
	if err := ClearReadyMarker(updateDir, "1.1.0"); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("new executable"))
	owner, err := FileOwnerIdentity(staged)
	if err != nil {
		t.Fatal(err)
	}
	protected, err := ProtectStagedBinary(staged, current, hex.EncodeToString(digest[:]), owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := ReplaceBinary(current, protected, PendingRecord{PreviousVersion: "1.0.0", AttemptedVersion: "1.1.0", InstallPath: current}); err != nil {
		t.Fatal(err)
	}
	recovery, err := PrepareStartup(updateDir, current, "1.1.0", "")
	if err != nil || !recovery.RolledBack || recovery.Finalized {
		t.Fatalf("recovery with cleared stale marker = %+v, %v; want rollback", recovery, err)
	}
}

func TestAttemptMarkerCanOnlyBeConsumedOnce(t *testing.T) {
	updateDir := filepath.Join(t.TempDir(), "update")
	if err := WriteAttemptMarker(updateDir, "1.1.0"); err != nil {
		t.Fatal(err)
	}
	consumed, err := ConsumeAttemptMarker(updateDir, "1.1.0")
	if err != nil || !consumed {
		t.Fatalf("first consume = %t, %v", consumed, err)
	}
	consumed, err = ConsumeAttemptMarker(updateDir, "1.1.0")
	if err != nil || consumed {
		t.Fatalf("second consume = %t, %v", consumed, err)
	}
}

func TestProtectStagedBinaryRejectsDigestMismatchAndUnsafeVersion(t *testing.T) {
	root := t.TempDir()
	current := filepath.Join(root, "casanon")
	staged := filepath.Join(root, "staged")
	if err := os.WriteFile(current, []byte("old executable"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staged, []byte("untrusted"), 0o700); err != nil {
		t.Fatal(err)
	}
	owner, err := FileOwnerIdentity(staged)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ProtectStagedBinary(staged, current, strings.Repeat("0", 64), owner); err == nil {
		t.Fatal("digest mismatch was accepted")
	}
	if validUpdateVersion("../casanon") {
		t.Fatal("path traversal version was accepted")
	}
}
