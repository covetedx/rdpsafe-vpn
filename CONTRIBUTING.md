# Contributing

Contributions, bug reports, and pull requests are welcome.

## Development

Requires Go 1.24 or newer.

```bash
go vet ./...
go test -v ./...
go build ./cmd/rdpsafe-vpn
```

## Guidelines

- Keep changes focused and add unit tests for new behavior or bug fixes.
- Do not commit WireGuard keys, `.conf` files, personal IPs, or build artifacts.
- All contributions are licensed under GNU GPLv3.
