# Contributing to agentir

Contributions are welcome. Before opening a pull request, please keep changes focused and tested offline.

## Development setup

- Go 1.24 or newer (`CGO_ENABLED=0` is used for release builds).
- Run checks locally:

```sh
gofmt -w .
go vet ./...
go test -race -count=1 ./...
go build ./cmd/agentir
```

## Pull request guidelines

1. Keep each PR scoped to a single bug fix, parser, rule, or documentation change.
2. Add unit tests for new parsers or carving edge cases using synthetic fixtures only. Never commit real user histories, tokens, or personal data.
3. For security vulnerabilities, please follow [SECURITY.md](SECURITY.md) rather than opening a public issue.
