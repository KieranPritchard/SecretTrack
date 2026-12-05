package models

import (
	"strings"
	"testing"
)

func TestHintRedactsShortSecretsAndPreviewsLongSecrets(t *testing.T) {
	if got := Hint("short-secret"); got != "[redacted]" {
		t.Fatalf("Hint(short secret) = %q, want [redacted]", got)
	}

	secret := "abcd" + strings.Repeat("x", 8) + "wxyz"
	if got, want := Hint(secret), "abcd…wxyz"; got != want {
		t.Fatalf("Hint(long secret) = %q, want %q", got, want)
	}
}

func TestHintCountsUnicodeRunes(t *testing.T) {
	// The preview length is measured in runes so multibyte characters stay intact.
	secret := "密钥前缀" + strings.Repeat("界", 8) + "密钥后缀"
	if got, want := Hint(secret), "密钥前缀…密钥后缀"; got != want {
		t.Fatalf("Hint(unicode secret) = %q, want %q", got, want)
	}
}
