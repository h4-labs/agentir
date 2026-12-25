package leakcheck

import (
	"strings"
	"testing"
)

func TestCrossFormatDedupAndRedactText(t *testing.T) {
	// Synthetic Anthropic-shaped key (never real) with high entropy.
	body := "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789_-aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789_-aBcDeFgHiJkLmNoPqRs"
	fakeAnthropic := "sk-ant-api03-" + body[:93] + "AA"

	mEnv := ScanText(`ANTHROPIC_API_KEY="` + fakeAnthropic + `"`)
	mJSON := ScanText(`{"key": "` + fakeAnthropic + `"}`)
	if len(mEnv) != 1 || len(mJSON) != 1 {
		t.Fatalf("expected exactly 1 deduped match in each format, got env=%+v json=%+v", mEnv, mJSON)
	}
	if mEnv[0].Fingerprint != mJSON[0].Fingerprint {
		t.Fatalf("expected identical fingerprint across env/json, got %s vs %s", mEnv[0].Fingerprint, mJSON[0].Fingerprint)
	}
	if strings.HasPrefix(strings.ToLower(mEnv[0].Mask), "anthrop") {
		t.Fatalf("mask captured variable name instead of secret prefix: %s", mEnv[0].Mask)
	}

	// Ensure RedactText catches tokens beyond the old 6-pattern regex (e.g. gho_, AIza, sk-or-v1-).
	fakeGHO := "gho_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
	red, changed := RedactText(`{"token": "` + fakeGHO + `"}`)
	if !changed || strings.Contains(red, fakeGHO) || !strings.Contains(red, `"token": "[CREDENTIAL_REDACTED]"`) {
		t.Fatalf("expected RedactText to scrub gho_ token cleanly, got changed=%v red=%q", changed, red)
	}
}
