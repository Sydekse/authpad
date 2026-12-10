package security

import (
	"errors"
	"strings"
	"testing"
)

func TestSealRoundTripAndBindings(t *testing.T) {
	key, err := DeriveKey("integration-test-session-secret-32chars", "test/v1")
	if err != nil {
		t.Fatal(err)
	}
	a, err := Seal(key, "JBSWY3DPEHPK3PXP", "factor-1")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Seal(key, "JBSWY3DPEHPK3PXP", "factor-1")
	if a == b {
		t.Fatal("two seals of one value are identical; the nonce is not random")
	}
	if !IsSealed(a) || strings.Contains(a, "JBSWY3DPEHPK3PXP") {
		t.Fatalf("sealed value %q is not a v1 ciphertext", a)
	}
	if got, err := Open(key, a, "factor-1"); err != nil || got != "JBSWY3DPEHPK3PXP" {
		t.Fatalf("Open = %q, %v", got, err)
	}

	other, _ := DeriveKey("integration-test-session-secret-32chars", "other/v1")
	tampered := a[:len(a)-2] + "AA"
	for name, open := range map[string]func() (string, error){
		"wrong key":     func() (string, error) { return Open(other, a, "factor-1") },
		"wrong aad":     func() (string, error) { return Open(key, a, "factor-2") },
		"tampered":      func() (string, error) { return Open(key, tampered, "factor-1") },
		"not sealed":    func() (string, error) { return Open(key, "JBSWY3DPEHPK3PXP", "factor-1") },
		"truncated":     func() (string, error) { return Open(key, "v1:AAAA", "factor-1") },
		"missing key":   func() (string, error) { return Open(nil, a, "factor-1") },
		"bad base64url": func() (string, error) { return Open(key, "v1:!!!", "factor-1") },
	} {
		if got, err := open(); err == nil {
			t.Errorf("%s: Open succeeded with %q", name, got)
		}
	}
}

func TestDeriveKeyNeedsASecret(t *testing.T) {
	if _, err := DeriveKey("", "test/v1"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("DeriveKey(\"\") err = %v, want ErrNoKey", err)
	}
	if _, err := Seal(nil, "x", ""); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Seal(nil key) err = %v, want ErrNoKey", err)
	}
}
