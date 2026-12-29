package parsers

import (
	"strings"
	"testing"
)

func TestScrubSecretsURLAndXAI(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		wantSub  []string
		forbid   []string
		wantChgd bool
	}{
		{
			name:     "url userinfo",
			in:       "curl https://alice:s3cretpass@api.example.com/v1/items",
			wantSub:  []string{"https://[CREDENTIAL_REDACTED]:[CREDENTIAL_REDACTED]@api.example.com/v1/items"},
			forbid:   []string{"alice", "s3cretpass"},
			wantChgd: true,
		},
		{
			name:     "oauth fragment tokens",
			in:       "redirect (https://app.example.com/cb#access_token=opaque_tok_987654&id_token=opaque_id_123456&state=xyz)",
			wantSub:  []string{"#access_token=[CREDENTIAL_REDACTED]", "&id_token=[CREDENTIAL_REDACTED]", "&state=xyz)"},
			forbid:   []string{"opaque_tok_987654", "opaque_id_123456"},
			wantChgd: true,
		},
		{
			name:     "oauth query secrets",
			in:       "GET /oauth?code=oauth_code_12345&client_secret=super_secret_val&page=2",
			wantSub:  []string{"code=[CREDENTIAL_REDACTED]", "client_secret=[CREDENTIAL_REDACTED]", "&page=2"},
			forbid:   []string{"oauth_code_12345", "super_secret_val"},
			wantChgd: true,
		},
		{
			name:     "short query flags untouched",
			in:       "GET /api?auth=1&token=abc&code=200",
			wantSub:  []string{"GET /api?auth=1&token=abc&code=200"},
			wantChgd: false,
		},
		{
			name:     "xai api key",
			in:       "XAI_API_KEY=" + "xai-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh",
			wantSub:  []string{"XAI_API_KEY=[CREDENTIAL_REDACTED]"},
			forbid:   []string{"AbCdEfGhIjKlMnOpQrStUvWxYz0123456789AbCdEfGh"},
			wantChgd: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, chgd := ScrubSecrets(tc.in)
			if chgd != tc.wantChgd {
				t.Fatalf("changed=%v want=%v (got=%q)", chgd, tc.wantChgd, got)
			}
			for _, w := range tc.wantSub {
				if !strings.Contains(got, w) {
					t.Fatalf("missing %q in %q", w, got)
				}
			}
			for _, f := range tc.forbid {
				if strings.Contains(got, f) {
					t.Fatalf("secret %q leaked in %q", f, got)
				}
			}
		})
	}
}
