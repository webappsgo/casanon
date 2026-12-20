package backup

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestEncryptedArchiveRoundTripAndHeader(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data, manifest, err := Create([]File{{Path: "server.yml", Data: []byte("server: {}\n"), ModTime: now}}, Options{
		Version: "1.0.0", AppVersion: "1.0.0", CreatedBy: "steward", CreatedAt: now, SnapshotAt: now, Password: "correct horse",
	})
	if err != nil {
		t.Fatal(err)
	}
	header, err := InspectHeader(data)
	if err != nil {
		t.Fatal(err)
	}
	if !header.Encrypted || header.BaseName != "" || header.Memory != defaultMemory || header.Iterations != defaultIterations || header.Parallelism != defaultParallelism {
		t.Fatalf("unexpected header: %+v", header)
	}
	valid, err := ValidatePassword(data, "correct horse")
	if err != nil || !valid {
		t.Fatalf("password validation: valid=%v err=%v", valid, err)
	}
	valid, err = ValidatePassword(data, "wrong password")
	if err != nil || valid {
		t.Fatalf("wrong password validation: valid=%v err=%v", valid, err)
	}
	archive, err := Read(data, "correct horse", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if archive.Manifest.SHA256 != manifest.SHA256 || !bytes.Equal(archive.Files["server.yml"].Data, []byte("server: {}\n")) {
		t.Fatal("round trip content or manifest mismatch")
	}
	if _, err := Read(data, "wrong password", Limits{}); err != ErrPassword {
		t.Fatalf("wrong password error = %v", err)
	}
}

func TestSecretsAreSanitizedAndPrivate(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	data, _, err := Create([]File{{Path: "secrets.yml", Data: []byte("server:\n  token: secret-token\nbackup:\n  encryption:\n    password: archive-password\nother:\n  value: retained\n"), ModTime: now}}, Options{CreatedAt: now, SnapshotAt: now})
	if err != nil {
		t.Fatal(err)
	}
	archive, err := Read(data, "", Limits{})
	if err != nil {
		t.Fatal(err)
	}
	got := string(archive.Files["secrets.yml"].Data)
	if strings.Contains(got, "secret-token") || strings.Contains(got, "archive-password") || !strings.Contains(got, "retained") {
		t.Fatalf("secrets sanitization failed: %s", got)
	}
	if archive.Files["secrets.yml"].Mode&0077 != 0 {
		t.Fatalf("secrets.yml mode is not private: %o", archive.Files["secrets.yml"].Mode)
	}
}

func TestRejectsUnsafePathsAndHeaderParameters(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	if _, _, err := Create([]File{{Path: "../outside", Data: []byte("x"), ModTime: now}}, Options{CreatedAt: now, SnapshotAt: now}); err == nil {
		t.Fatal("unsafe path was accepted")
	}
	data, _, err := Create([]File{{Path: "safe", Data: []byte("x"), ModTime: now}}, Options{CreatedAt: now, SnapshotAt: now, Password: "password"})
	if err != nil {
		t.Fatal(err)
	}
	data[21] = 0
	data[22] = 0
	data[23] = 0
	data[24] = 1
	if _, err := InspectHeader(data); err == nil {
		t.Fatal("out-of-range Argon2 memory was accepted")
	}
}
