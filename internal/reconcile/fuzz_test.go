package reconcile

import (
	"bytes"
	"testing"

	"github.com/h4-labs/agentir/internal/parsers"
)

func FuzzReconcile(f *testing.F) {
	f.Add([]byte(`{"time_iso":"2026-12-25T00:00:00Z","mcp":{"event_type":"mcp.tool_call","method":"tools/call","tool_name":"read_file","blocked":false}}`), "read_file", "preview text", false)
	f.Add([]byte(`{"time_iso":"2026-12-25T00:00:00Z","mcp":{"event_type":"mcp.tool_call","method":"tools/call","tool_name":"shell_exec","blocked":true}}`), "shell_exec", "shell_exec curl", true)
	f.Add([]byte("not-json\n{}\n"), "", "", false)

	f.Fuzz(func(t *testing.T, wire []byte, toolName, preview string, carved bool) {
		ep := &parsers.CaseReport{
			Records: []parsers.ArtifactRecord{
				{
					Agent:          "codex",
					ToolName:       toolName,
					MessagePreview: preview,
					RecoveredDel:   carved,
					SourceFile:     "/tmp/fuzz.sqlite",
				},
			},
		}
		_, _ = Reconcile(bytes.NewReader(wire), []byte("fuzz-key"), ep)
		_ = containsWordBoundary(preview, toolName)
	})
}
