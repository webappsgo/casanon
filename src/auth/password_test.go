package auth

import (
	"strings"
	"testing"
)

func TestHashAndVerifyPassword(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=65536,t=3,p=4$") {
		t.Fatalf("hash has unexpected format: %q", hash)
	}
	valid, err := VerifyPassword(hash, "correct horse battery staple")
	if err != nil || !valid {
		t.Fatalf("valid password rejected: valid=%t err=%v", valid, err)
	}
	valid, err = VerifyPassword(hash, "incorrect")
	if err != nil || valid {
		t.Fatalf("incorrect password accepted: valid=%t err=%v", valid, err)
	}
}

func TestHashPasswordRejectsWhitespace(t *testing.T) {
	if _, err := HashPassword(" password "); err == nil {
		t.Fatal("password with surrounding whitespace was accepted")
	}
}

func TestVerifyPasswordRejectsUnsafeParameters(t *testing.T) {
	if _, err := VerifyPassword("$argon2id$v=19$m=999999999,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "password"); err == nil {
		t.Fatal("unsafe hash parameters were accepted")
	}
}
