# RDPSafe VPN

[![CI](https://github.com/covetedx/rdpsafe-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/covetedx/rdpsafe-vpn/actions/workflows/ci.yml)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE)

[Türkçe Dokümantasyon](docs/README.tr.md)

RDPSafe VPN is a single-binary, user-space WireGuard proxy built for Windows RDP servers, Linux cloud VMs, and workstations where creating a system TUN interface or rewriting the routing table would lock you out of your RDP or SSH session.

Instead of installing a virtual NIC or modifying OS routes, RDPSafe VPN runs WireGuard (`wireguard-go`) and a TCP/IP stack (`gVisor netstack`) completely in user space and exposes local **HTTP/HTTPS (`127.0.0.1:10809`)** and **SOCKS5 (`127.0.0.1:10808`)** proxies alongside a local **Web Control Panel (`http://127.0.0.1:10810`)**.

## Features

- **Zero RDP / SSH lockout risk:** No admin/root privileges, no TUN/TAP driver, and no changes to the OS routing table.
- **Provider-agnostic WireGuard:** Drop any standard `.conf` file or `.zip` server bundle from Mullvad, Proton VPN, IVPN, Cloudflare WARP (`Reserved` bytes supported), or your own self-hosted WireGuard server.
- **Fail-closed local proxies:** When no tunnel is active, local HTTP (`503`) and SOCKS5 proxies refuse traffic rather than leaking over your VM's direct IP.
- **Embedded Web Control Panel:** Drag-and-drop `.conf`/`.zip` import, paste config text, searchable profile list, live Mbps telemetry sparkline, handshake age indicator, and built-in **Test IP** check comparing Direct VM IP vs VPN Exit IP.
- **Smart LAN Bypass (SSRF-safe):** Routes literal loopback, RFC1918, cloud metadata IPs (`169.254.169.254`), and `.local`/`.internal`/`.oraclevcn.com` names directly (while still validating resolved IPs against the local loopback guard), keeping tunnel DNS servers and explicit `AllowedIPs` inside WireGuard.
- **IPv6 & split-tunnel leak protection:** IPv4-only profiles reject IPv6 targets and resolve IPv4-only inside the tunnel; out-of-range destinations fail closed.
- **Crash-safe Windows System Proxy:** Optional one-click WinINET proxy toggle for browsers on Windows. Automatically restores your prior proxy settings on disconnect, exit, or restart after an unexpected crash.
- **Optional Auto-Failover:** Runs 60-second in-tunnel DNS/TCP health checks and rotates to the next saved profile after two consecutive failures.

## Quick Start

Download the latest binary for your OS from the [Releases](https://github.com/covetedx/rdpsafe-vpn/releases) page, or build from source:

```bash
go build -trimpath -ldflags="-s -w" -o rdpsafe-vpn ./cmd/rdpsafe-vpn
```

### Windows / Desktop

Double-click `rdpsafe-vpn.exe` (or run it from a terminal):

```powershell
.\rdpsafe-vpn.exe
```

Your browser opens `http://127.0.0.1:10810`. Drop a WireGuard `.conf` file or `.zip` bundle into the dropzone, click **Connect**, and point your browser or application to:

- HTTP / HTTPS proxy: `127.0.0.1:10809`
- SOCKS5 proxy: `127.0.0.1:10808`

If any default port (`10808`/`10809`/`10810`) is already in use by another proxy tool, RDPSafe VPN automatically binds the next available port and displays a notice in the Web UI.

On Windows you can also toggle **Windows System Proxy** directly from the Web UI once connected.

### Headless Linux Cloud VM (SSH Port Forward)

The Web UI binds strictly to loopback (`127.0.0.1:10810`) for security. On a headless server, run it without opening a browser and forward the UI port over SSH:

```bash
# On the remote VM
./rdpsafe-vpn -no-open

# From your local machine
ssh -L 10810:127.0.0.1:10810 user@your-vm
```

Then open `http://127.0.0.1:10810` locally, or run ephemerally from the CLI without saving keys to disk:

```bash
./rdpsafe-vpn -conf ./my-wireguard.conf -no-open
curl --proxy http://127.0.0.1:10809 https://api.ipify.org
```

### macOS Gatekeeper Note

Unsigned release binaries downloaded with a browser on macOS may trigger Gatekeeper. Remove the quarantine attribute before running:

```bash
xattr -d com.apple.quarantine ./rdpsafe-vpn
```

## CLI Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-conf` | `""` | Run a WireGuard `.conf` ephemerally without copying it into `profiles/` |
| `-profile` | `""` | Connect a saved profile name automatically on startup |
| `-data-dir` | `./data` | Directory for saved profiles and `settings.json` (falls back to OS user config dir if unwritable) |
| `-http` | `127.0.0.1:10809` | Local HTTP/HTTPS proxy listen address |
| `-socks5` | `127.0.0.1:10808` | Local SOCKS5 proxy listen address |
| `-ui` | `127.0.0.1:10810` | Local Web UI listen address (loopback only) |
| `-allow-lan` | `false` | Allow binding `-http` and `-socks5` to non-loopback interfaces |
| `-bypass-lan` | `true` | Route literal loopback, RFC1918, and cloud metadata IPs directly |
| `-failover` | `false` | Rotate to the next saved profile after 2 failed 60s health probes |
| `-system-proxy` | `false` | Enable Windows System Proxy when connected via `-conf` or `-profile` |
| `-no-open` | `false` | Do not launch the default browser on startup |
| `-version` | `false` | Print version and exit |

## Security Notes

- WireGuard `PrivateKey` and `PresharedKey` values are never returned by any HTTP API endpoint.
- The Web Control Panel enforces loopback-only `Host` headers on every request and exact `Origin` + `Sec-Fetch-Site` validation on every `POST` request to prevent DNS-rebinding and cross-site attacks.
- Saved profiles and `settings.json` are written atomically with `0600` permissions inside a `0700` data directory. On multi-user Windows servers, run the binary from a per-user directory (such as `%USERPROFILE%`) or pass `-data-dir` under `%APPDATA%` so NTFS ACLs keep saved `.conf` files private to your account.

See [SECURITY.md](SECURITY.md) for reporting vulnerabilities.

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
