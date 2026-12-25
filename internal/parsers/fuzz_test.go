package parsers

import "testing"

func FuzzEventMetaAndScrub(f *testing.F) {
	f.Add(`{"timestamp":"2026-12-25T00:00:00Z","session_id":"s1","type":"assistant","message":{"content":[{"type":"tool_use","name":"bash","input":{"command":"ls"}}]}}`)
	f.Add(`{"ts":1798160400000,"payload":{"name":"fetch"},"function":{"name":"run"}}`)
	f.Add(`not-json`)

	f.Fuzz(func(t *testing.T, raw string) {
		if len(raw) > 64*1024 {
			return
		}
		_, _, _, _, _ = extractJSONEventMeta(raw)
		_, _ = ScrubSecrets(raw)
		_ = normalizeTimestamp(raw)
	})
}
