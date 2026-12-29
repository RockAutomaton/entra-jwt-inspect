# entra-jwt-inspect (Go)

Zero-dependency Go CLI to decode and inspect **Microsoft Entra ID** JWTs 100% locally — highlighting `tid`, `oid`, `scp`, `roles`, `aud`, `azp`/`appid`, expiry countdowns, and optional `--require-scope` checks for CI/CD and local debugging.

> **Browser version:** Try it offline in your browser at [rockautomaton / tools#jwt](https://yellow-water-08d0f590f.5.azurestaticapps.net/tools.html#jwt).

## Install & Run

```bash
go install github.com/RockAutomaton/entra-jwt-inspect/cmd/entra-jwt-inspect@latest

# Inspect the built-in sample Entra ID token
entra-jwt-inspect --sample

# Inspect a token from stdin and require mcp.invoke
pbpaste | entra-jwt-inspect --require-scope mcp.invoke

# Machine-readable JSON output
entra-jwt-inspect --sample --json
```

## Development

```bash
gofmt -l .
go vet ./...
go test -race -v ./...
```

## Security Note

This tool decodes tokens offline **without** verifying cryptographic signatures. Always validate signatures against Entra JWKS (`iss`, `aud`, `exp`, `scp`/`roles`) in production services.

## License

Released under the [MIT License](LICENSE).
