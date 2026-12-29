package leakcheck

import (
	"sort"
	"strings"
	"testing"
)

func naiveScanFingerprints(text string) []string {
	seen := map[string]bool{}
	for _, rule := range DefaultRules {
		for _, m := range rule.Regex.FindAllStringSubmatch(text, -1) {
			idx := rule.Group
			if idx >= len(m) {
				idx = 0
			}
			sec := m[idx]
			if sec != "" && !isPlaceholder(sec) {
				seen[fingerprintSecret(sec)] = true
			}
		}
	}
	low := strings.ToLower(text)
	for _, rule := range CommunityRules {
		if !matchesAnyKeyword(low, rule.Keywords) {
			continue
		}
		for _, m := range rule.Regex.FindAllStringSubmatch(text, -1) {
			idx := rule.SecretGroup
			if idx >= len(m) {
				idx = 0
			}
			sec := m[idx]
			if len(sec) >= 12 && !isPlaceholder(sec) && (rule.Entropy <= 0 || shannonEntropy(sec) >= rule.Entropy) {
				seen[fingerprintSecret(sec)] = true
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestPrefilterMatchesNaiveScan(t *testing.T) {
	if len(defaultTriggers) != len(DefaultRules) {
		t.Fatalf("defaultTriggers len=%d != DefaultRules len=%d", len(defaultTriggers), len(DefaultRules))
	}
	samples := []string{
		"ordinary clean text with zero credentials at all",
		"sk-ant-" + "api03-K9mN2pQ5rS8tV1wX4yZ7aB0cD3eF6gH9",
		"sk-proj-" + "M4nB7vC2xZ5lK8jH1gF4dS7aP0oI3uY6",
		"sk-or-v1-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0",
		"gsk_" + "Q7wE2rT5yU8iO1pA4sD7fG0hJ3kL6zX9cV",
		"AK" + "IA9Q8W7E6R5T4Y3U2I and AS" + "IA9Q8W7E6R5T4Y3U2I",
		"ghp_" + "Z1x2C3v4B5n6M7a8S9d0F1g2H3j4K5l6Q7w8",
		"github_pat_" + "11AAABBB22CCCDDD33EEEFFF44GGGHHH55",
		"glpat" + "-AbCdEf1234567890XyZw",
		"AIza" + "SyD9mN2pQ5rS8tV1wX4yZ7aB0cD3eF6gH9Q",
		"hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345678",
		"sk_" + "live_AbCdEf1234567890XyZwVuTs",
		"xoxb" + "-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrSt",
		"npm_" + "AbCdEfGhIjKlMnOpQrStUvWxYz12345678",
		"pypi-" + "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4LTkwYWItY2RlZi0xMjM0",
		"SG." + "AbCdEf1234567890.AbCdEf123456789012345678901234",
		"-----BEGIN OPENSSH " + "PRIVATE KEY-----",
		"eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0." + "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
		"AGE-SECRET-" + "KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE",
		"xai-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh",
		"mix: A3-" + "ABC123-DEF45678901-GHIJK-LMNOP-QRSTU",
		"upper/lower edge: aIzA prefix vs real AIza" + "SyD9mN2pQ5rS8tV1wX4yZ7aB0cD3eF6gH9Q",
		"placeholder sk-proj-" + "YOUR_API_KEY_EXAMPLE_000000000000",
	}
	for _, s := range samples {
		want := naiveScanFingerprints(s)
		var got []string
		for _, m := range ScanText(s) {
			got = append(got, m.Fingerprint)
		}
		sort.Strings(got)
		if len(got) != len(want) {
			t.Fatalf("mismatch for %q: got=%v want=%v", s, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("fp mismatch for %q: got=%v want=%v", s, got, want)
			}
		}
	}
}
