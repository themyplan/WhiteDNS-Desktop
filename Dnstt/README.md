# WhiteDNS DNSTT engine

Local SOCKS5 CONNECT helper that carries TCP through a DNSTT tunnel, built on
the VayDNS client library (`github.com/net2share/vaydns` v0.2.8). It is the
DNSTT counterpart of `../Soar/main.go`; the desktop launches it the same way
(`-config <file> -resolvers <file>`, optionally `-scan-only`) and parses the
same `WD_*` log lines.

## Pin

See `../vendor/dnstt.json`: VayDNS v0.2.8, commit
`a0ff70110d5e96686ab8f4c8e1c44cd09be07a75`. The VayDNS license (CC0-1.0) is
in `COPYING` and is copied into release packages as `licenses/DNSTT-LICENSE.txt`.

## What Stage 3 exposes — and what it does not

- Transport is `dnstt` (DNSTT-compat, the default), `vaydns`
  (VayDNS-native) or `slipstream` (prebuilt slipstream-client child,
  Windows x64 only). `masterdns` and any other transport are rejected at
  import and at runtime.
- Backend is `socks` or `ssh` only. No shadowsocks backend, no custom backend.
- Wire values come from the config's transport mode (see the table below).
  The `dnstt*` constants in `main.go` are the DNSTT-compat preset; the
  `vaydns*` constants are the VayDNS-native defaults. There is no
  max_num_labels, RPS or DoH/DoT control anywhere.
- TCP only. The SOCKS listener accepts CONNECT and rejects BIND and
  UDP ASSOCIATE, like Soar.
- DNSTT is slow: the first connection takes many seconds. The helper keeps
  probing the backend (dial `www.gstatic.com:80` through the tunnel) and
  only opens the local SOCKS listener after the first successful probe.
  It prints `DNSTT_READY authenticated=1 probe=1` and
  `WD_PROGRESS phase=connected percent=100` at that point.

## Native vs compat defaults

`0` / empty means the mode default. An explicit value overrides it
(validation ranges in parentheses).

| Field | DNSTT-compat (`dnstt`, default) | VayDNS-native (`vaydns`) |
|---|---|---|
| `DnsttCompat` | `true` | `false` (or `true` if `dnstt_compat` is set) |
| `RecordType` | `txt` only | `txt`, `cname`, `a`, `aaaa`, `mx`, `ns`, `srv` |
| `ClientIDSize` | `8` (only `0` or `8` accepted) | `2` (1–8) |
| `MaxQnameLen` | `253` (64–253) | `101` (64–253) |
| `IdleTimeout` | `2m` (10–300s) | `10s` (10–300s) |
| `KeepAlive` | `10s` (1–60s) | `2s` (1–60s) |

Keep-alive must be shorter than the idle timeout when both are set.
`null` and `caa` record types exist in the wire spec but are not accepted:
this build cannot emit them.

**Both sides must use the same mode.** A client in one mode and a server in
the other never complete the handshake, and the failure is silent — the
helper just keeps probing. If a native profile never connects, check the
server's mode first.

## SlipStream

`transport: "slipstream"` does not use the VayDNS library. The wrapper
spawns the prebuilt `slipstream-client` beside its own executable (see
`../vendor/slipstream.json`: Mygod/slipstream-rust v0.1.1, Windows x64
only; upstream deprecated 2026-08-28) as a child process:

- It picks a free `127.0.0.1` port, writes the certificate (if any) to a
  0600 PEM file, starts the child with `--domain`, `--resolver` (first
  effective resolver), `--tcp-listen-host 127.0.0.1`, `--tcp-listen-port`,
  `--congestion-control`, `--keep-alive-interval` (and `--authoritative`
  / `--cert` when set), polls the child's listener until it accepts (10s
  deadline), then probes the backend through it before opening the local
  SOCKS listener.
- The child's TCP listener is a PLAIN TCP port-forward, not SOCKS5: each
  accepted connection is one QUIC stream, and the SOCKS5/SSH backend
  protocol is spoken OVER that stream (`backendConfig.dialStream` is
  reused). There is no pubkey for SlipStream; `cert` is the optional
  server leaf certificate as base64url DER (empty = no pinning).
- Config fields: `cert`, `authoritative` (IP or IP:port),
  `congestion_control` (`bbr` or `dcubic`, default `bbr`),
  `keep_alive_interval` (milliseconds, 1–65535, default 400). The
  dnstt/vaydns wire fields are ignored for this transport.
- On stop the child gets SIGTERM (non-Windows), 2s of grace, then Kill.
- `-scan-only` is rejected for SlipStream: the scanner probes with the
  DNSTT server public key, which SlipStream does not have.

## Config

JSON, `DisallowUnknownFields`, 64 KiB limit:

```json
{
  "zone": "t.example.com",
  "pubkey": "<64 hex digits, 32-byte Curve25519 server public key>",
  "system_resolvers": ["1.1.1.1"],
  "backend": {"type": "socks", "user": "", "password": "", "pk": ""},
  "listen": "127.0.0.1:10887",
  "username": "",
  "password": "",
  "dial_timeout_seconds": 90,
  "transport": "dnstt",
  "dnstt_compat": false,
  "record_type": "",
  "clientid_size": 0,
  "max_qname_len": 0,
  "idle_timeout_seconds": 0,
  "keepalive_seconds": 0,
  "cert": "",
  "authoritative": "",
  "congestion_control": "",
  "keep_alive_interval": 0
}
```

- `zone`: one lowercase ASCII tunnel domain, at most 45 characters.
- `pubkey`: exactly 64 hex digits. (Soar uses a base64 Ed25519 key; DNSTT
  uses hex — do not confuse them.)
- `backend.type`: `socks` or `ssh`. For `socks`, `user`/`password` are the
  SOCKS5 credentials of the server-side proxy (both or neither). For `ssh`,
  `user` plus `password` and/or `pk` are required; `pk` is the SSH private
  key as base64url-encoded PEM bytes.
- `transport`: `dnstt` (DNSTT-compat, the default; empty means the same),
  `vaydns` (VayDNS-native) or `slipstream` (prebuilt child process, see
  above). `dnstt_compat` forces the compat wire format even in `vaydns`
  mode.
- `cert`, `authoritative`, `congestion_control`, `keep_alive_interval`:
  SlipStream-only; ignored by the other transports (see above).
- `record_type`: empty means `txt`. Compat mode accepts only `txt`; native
  mode accepts `txt`, `cname`, `a`, `aaaa`, `mx`, `ns`, `srv` — not `null`
  or `caa`.
- `clientid_size`, `max_qname_len`, `idle_timeout_seconds`,
  `keepalive_seconds`: `0` means the mode default (see the table above);
  otherwise the explicit value. Keep-alive must be shorter than the idle
  timeout when both are set.
- `listen`: loopback only, default `127.0.0.1:10887` (not Soar's 10886).
- `username`/`password`: optional authentication for the local SOCKS
  listener itself (both or neither).
- Resolvers come from the `-resolvers` file; the chain is profile
  resolvers, then `system_resolvers`, then `8.8.8.8:53` and `1.1.1.1:53`.

## CLI

```
dnstt-client -config <file> -resolvers <file> [-scan-only] [-version]
```

`-scan-only` probes each resolver in the `-resolvers` file with the backend
check (at most 8 workers) and emits `WD_SCAN event=valid|rejected` lines
plus a final `WD_SCAN event=complete total=.. valid=.. rejected=..` line.
It is rejected for SlipStream configs (no server public key to probe with).
A line containing `STOP` on stdin stops the process.

## Build

No `go.sum` is committed: there is no Go toolchain on some build machines
by design. The desktop Makefile runs `go mod tidy` before building in CI:

```
(cd ../Dnstt && go mod tidy && CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "../desktop/clients/dnstt-client-<goos>-<arch>[.exe]" .)
```

Tests (config validation only, no network):

```
go -C Dnstt test ./...
```

`TestStage1ConfigDefaultsToCompatPreset` is the regression guard: a Stage 1
config with no transport or wire fields must resolve to the exact
DNSTT-compat preset. `TestCompatForcing` covers `vaydns` +
`dnstt_compat=true` resolving to the same preset. The `TestSlipstream*`
tests cover the SlipStream config (no pubkey, cert validation, congestion
control / keep-alive bounds, JSON round-trip, child lookup and PEM
conversion) and the `-scan-only` rejection.
