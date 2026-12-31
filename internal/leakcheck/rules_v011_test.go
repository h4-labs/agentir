package leakcheck

import (
	"strings"
	"testing"
)

func TestV011ModernPlatformAndAITokens(t *testing.T) {
	if len(DefaultRules) != 33 {
		t.Fatalf("expected 28 DefaultRules (got %d)", len(DefaultRules))
	}
	if len(defaultTriggers) != len(DefaultRules) {
		t.Fatalf("defaultTriggers (%d) out of sync with DefaultRules (%d)", len(defaultTriggers), len(DefaultRules))
	}
	cases := []struct {
		kind string
		tok  string
	}{
		{"cloudflare_account_token", "cfat_" + "a1B2c3D4e5F6g7H8" + "i9J0k1L2m3N4o5P6"},
		{"cloudflare_user_token", "cfut_" + "z9Y8x7W6v5U4t3S2" + "r1Q0p9O8n7M6l5K4"},
		{"supabase_access_token", "sbp_" + strings.Repeat("0123456789abcdef", 2) + "01234567"},
		{"supabase_secret_key", "sb_secret_" + "a1B2c3D4e5F6g7" + "H8i9J0k1L2m3"},
		{"vercel_token", "vcp_" + "a1B2c3D4e5F6g7" + "H8i9J0k1L2m3N4"},
		{"replicate_api_token", "r8_" + "a1B2c3D4e5F6g7H8" + "i9J0k1L2m3N4o5P6"},
		{"pinecone_api_key", "pcsk_" + "a1B2c3D4e5F6g7H8i9J0k1L2" + "m3N4o5P6q7R8s9T0u1"},
		{"tavily_api_key", "tvly-" + "a1B2c3D4e5F6g7" + "H8i9J0k1L2m3"},
	}
	for _, tc := range cases {
		red, changed := RedactText("token=" + tc.tok + " end")
		if !changed || strings.Contains(red, tc.tok) {
			t.Fatalf("%s leaked token in %q (changed=%t)", tc.kind, red, changed)
		}
		defHits, _ := rulePrefilter.matchRules("token=" + tc.tok)
		if len(defHits) == 0 {
			t.Fatalf("prefilter missed %s", tc.kind)
		}
	}
}
