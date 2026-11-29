# DNSTT (Stage 3)

DNSTT carries TCP inside DNS queries and answers. The client sends queries
for names under a domain you control, through public DNS resolvers, and the
DNSTT server answers them. Traffic runs over KCP for reliability, Noise for
encryption, and smux so many connections share one tunnel. TCP only; UDP is
not supported.

This is Stage 3. It adds the SlipStream transport mode to the DNSTT engine
from Stages 1–2, reusing the same wrapper, import type and profile key.
Stage 2 added the VayDNS-native transport mode; Stage 1 added DNSTT as a
fourth desktop engine next to MasterDNS, CottenDNS and Soar, mirroring how
Soar was added in 1.3.1.

## Choice

The original `dnstt` is deprecated and binaries-only, so it is not used.
The implementation uses the **VayDNS client library**
(`github.com/net2share/vaydns` v0.2.8, commit
`a0ff70110d5e96686ab8f4c8e1c44cd09be07a75`) in two modes: **DNSTT-compat**
(`DnsttCompat=true`, the default), which speaks the original dnstt wire
format and can talk to original DNSTT servers, and **VayDNS-native**
(`DnsttCompat=false`), which speaks the VayDNS wire format and needs a
VayDNS server. Pin: `vendor/dnstt.json`. License: CC0-1.0,
in `Dnstt/COPYING`, distributed as `licenses/DNSTT-LICENSE.txt`.

The wrapper lives in `Dnstt/main.go` (module `whitedns-dnstt`, Go 1.25).
No `go.sum` is committed: there is no Go toolchain on some build machines
by design, so the desktop Makefile runs `go mod tidy` before building in
CI (`dnstt-client-target`).

## What is exposed — and what is NOT (gating)

Stage 3 exposes three transports and two backends:

- Transport: `dnstt` (DNSTT-compat, the default), `vaydns`
  (VayDNS-native) or `slipstream` (SlipStream, Windows x64 only — see
  "SlipStream mode" below). `masterdns` is rejected at import.
- Backend: `socks` or `ssh` only. No shadowsocks backend, no custom backend.
  (Shadowsocks was left out: the SlipStream server speaks SOCKS5/SSH over
  the tunnel stream, and adding a shadowsocks dialer was not trivial.)
- Wire values come from the profile's transport mode (see
  "VayDNS-native mode" below). There are no max_num_labels, RPS,
  certificate or congestion controls in the config, the profile, or the UI.
  `MaxStreams` stays fixed at 128.
- The DNSTT server forwards each tunnel stream to the one service it is
  set up for, usually a SOCKS5 proxy or an SSH server. The client speaks
  that protocol over the tunnel stream (SOCKS5 via `golang.org/x/net/proxy`,
  SSH via `golang.org/x/crypto/ssh` with `InsecureIgnoreHostKey`).

## VayDNS-native mode

`vaydns` is the same wrapper and library with `DnsttCompat` off. The wire
values are tunable per profile; `0` / empty means the mode default:

| Field | DNSTT-compat (`dnstt`) | VayDNS-native (`vaydns`) |
|---|---|---|
| `DnsttCompat` | `true` | `false` (or `true` if `dnstt_compat` is set) |
| `RecordType` | `txt` only | `txt`, `cname`, `a`, `aaaa`, `mx`, `ns`, `srv` |
| `ClientIDSize` | `8` (only `0` or `8` accepted) | `2` (1–8) |
| `MaxQnameLen` | `253` (64–253) | `101` (64–253) |
| `IdleTimeout` | `2m` (10–300s) | `10s` (10–300s) |
| `KeepAlive` | `10s` (1–60s) | `2s` (1–60s) |

Keep-alive must be shorter than the idle timeout when both are set. The
`null` and `caa` record types exist in the wire spec but are **not**
accepted: this build cannot emit them, so a server that only answers `null`
or `caa` records cannot be used.

**Both sides must match mode.** A client in one mode and a server in the
other never complete the handshake, and the failure is silent: the helper
just keeps probing the backend and never prints `DNSTT_READY`. If a native
profile never connects, check the server's mode first — nothing in the log
says "wrong mode".

The `dnstt_compat=true` form is a native profile that still speaks the
original wire format: transport `vaydns` with `dnstt_compat` set forces
`DnsttCompat=true`, so the effective wire is the compat preset (TXT, 8-byte
ClientID, 253-byte QNAME, 2m idle, 10s keep-alive) while the profile keeps
its `vaydns` transport. It exists for servers that are configured as
VayDNS but answer the original format.

Link examples (public keys below are synthetic example values):

```
dnst://t.example.com/vaydns/socks?pubkey=abababababababababababababababababababababababababababababababab&record-type=cname&clientid-size=4&max-qname-len=120&idle-timeout=2m&keepalive=5s#My VayDNS
dnst://t.example.com/vaydns/socks?pubkey=abababababababababababababababababababababababababababababababab&dnstt-compat=true#My VayDNS compat
```

The human form's durations are Go duration strings (`90s`, `2m`). The
base64-JSON form carries the same fields as `record_type`, `dnstt_compat`,
`clientid_size`, `max_qname_len`, `idle_timeout`, `keepalive` (duration
string or plain seconds). Wire parameters are written on export only when
non-default. On a `/dnstt/` link the wire parameters are ignored, except a
non-`txt` record type, which is rejected.

## dnst:// links

Spec: `dnst-url-spec` v1.0. Both forms are supported; both are parsed by
`desktop/internal/profiles/import.go`.

Human form:

```
dnst://<domain>/dnstt|vaydns/<backend>?pubkey=<64-hex>&user=..&password=..#tag
```

Examples (the public keys below are synthetic example values):

```
dnst://t.example.com/dnstt/socks?pubkey=abababababababababababababababababababababababababababababababab#My DNSTT
dnst://t.example.com/dnstt/ssh?pubkey=abababababababababababababababababababababababababababababababab&user=mehmet#My DNSTT SSH
```

Base64-JSON form:

```
dnst://<base64url JSON {"tag", "transport":{"type":"dnstt"|"vaydns","domain","pubkey"}, "backend":{"type","user","password","pk"}, "record_type","dnstt_compat","clientid_size","max_qname_len","idle_timeout","keepalive"}>
```

Example (same SSH profile as above, password authentication):

```json
{"tag":"My DNSTT SSH","transport":{"type":"dnstt","domain":"t.example.com","pubkey":"abababababababababababababababababababababababababababababababab"},"backend":{"type":"ssh","user":"mehmet","password":"secret"}}
```

```
dnst://eyJ0YWciOiJNeSBETlNUVCBTU0giLCJ0cmFuc3BvcnQiOnsidHlwZSI6ImRuc3R0IiwiZG9tYWluIjoidC5leGFtcGxlLmNvbSIsInB1YmtleSI6ImFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWJhYmFiYWIifSwiYmFja2VuZCI6eyJ0eXBlIjoic3NoIiwidXNlciI6Im1laG1ldCIsInBhc3N3b3JkIjoic2VjcmV0In19
```

A profile that carries an SSH private key (`pk`, base64url-encoded PEM) is
always exported in the JSON form, because the human form has no slot for it.

## SlipStream mode

`slipstream` is a third transport in the same wrapper and profile, but it
does **not** use the VayDNS library: the wrapper spawns the prebuilt
`slipstream-client` (Rust) as a child process and talks to it over a local
plain TCP port.

- **Pin:** `vendor/slipstream.json` — Mygod/slipstream-rust v0.1.1, commit
  `c7b265c11dd13d6dfd601bc81d54d61ee9bdde23`, release asset
  `slipstream-windows-x86_64.zip` (5,729,772 bytes, SHA-256
  `7efc45bafab08aebacba10aa19562793de29dcd67e89f75ce8a3942b8da1e59e`).
  License: Apache-2.0, in `vendor/licenses/SlipStream-LICENSE.txt`,
  distributed as `licenses/SLIPSTREAM-LICENSE.txt`.
- **Upstream is deprecated.** Mygod stopped maintaining slipstream-rust on
  2026-08-28 (discussion #111) and recommends MasterDNS instead. There is
  no new version to track; this pin is final unless the project is revived.
- **Windows x64 only.** The fork builds Windows on macOS runners and Rust
  MSVC cannot build there, so the client is downloaded prebuilt (Option A)
  by `slipstream-client-target` in `desktop/Makefile`, gated to
  `windows/amd64` (a no-op elsewhere, so Linux/macOS builds are unaffected).
  There is no Rust toolchain step, no windows-2025 build job, and no
  windows-arm64 build. `desktop/scripts/verify-slipstream-package.py`
  checks the downloaded client (size, marker string) and that the desktop
  app embeds it.
- **No server public key.** SlipStream has no pubkey: the profile stores no
  `encryptionKey`, and the server is pinned with an optional certificate
  instead (`cert`, base64url-encoded DER; empty means no pinning, and the
  client warns that this allows MITM). The dnstt/vaydns wire fields
  (record type, client ID, QNAME, idle timeout, keep-alive seconds) do not
  apply and are ignored.
- **SlipStream fields** (`0`/empty = default): `cert` (optional pin),
  `authoritative` (optional authoritative DNS server, IP or IP:port),
  `congestion_control` (`bbr` or `dcubic`, default `bbr`),
  `keep_alive_interval` (milliseconds, 1–65535, default 400). Resolvers
  come from the profile resolvers, as for the other transports.
- **How it runs.** The wrapper picks a free `127.0.0.1` port, writes the
  certificate (if any) to a 0600 PEM file, starts
  `slipstream-client --domain <domain> --resolver <first resolver>
  [--authoritative <IP:port>] --tcp-listen-host 127.0.0.1
  --tcp-listen-port <port> [--cert <pem>] --congestion-control
  <bbr|dcubic> --keep-alive-interval <ms>` as a child, polls its listener
  until it accepts (10s deadline), then opens its own authenticated SOCKS5
  listener only after a backend probe succeeds — the same
  `DNSTT_READY authenticated=1 probe=1` flow as DNSTT. **The child's TCP
  listener is a plain TCP port-forward, not SOCKS5**: each accepted
  connection is one QUIC stream, and the SOCKS5/SSH backend protocol is
  spoken over that stream. Do not point the desktop proxy at the child
  expecting SOCKS5. On stop the child gets SIGTERM (non-Windows), 2s of
  grace, then Kill. The runtime extracts the embedded client beside the
  wrapper in `<RuntimeDir>/helper/`; there is no go-build fallback for it
  (it is Rust and cannot be built by the Go wrapper).
- **Link forms** (JSON is canonical; the human form only carries the same
  fields as query parameters):

```
dnst://<base64url JSON {"tag", "transport":{"type":"slipstream","domain":"s.example.com","cert":"<base64url DER>","resolvers":["203.0.113.10:53"],"authoritative":false,"congestion_control":"bbr","keep_alive_interval":400}, "backend":{"type":"socks"}, "tag":"My Slipstream"}>
dnst://s.example.com/slipstream/socks?cert=<base64url DER>&authoritative=203.0.113.10:53&congestion-control=dcubic&keep-alive-interval=1000#My Slipstream
```

`authoritative` in the JSON form accepts a string (IP or IP:port) or
`false` (absent). SlipStream profiles are always exported in the JSON
form. `slipnet://` (SlipNet v2 pipe format) and `slipnet-bundle-enc://`
are **not** implemented. The DNSTT resolver scanner does **not** support
SlipStream (no pubkey — it would need a new probe design); `-scan-only`
with a SlipStream config fails with a clear error.

## Profile fields

- One tunnel domain (at most 45 characters, lowercase ASCII).
- `encryptionKey`: the server public key, **64 hex digits** (32-byte
  Curve25519). Soar uses a base64 Ed25519 key instead — do not confuse them.
- `encryptionMethod`: always `0`.
- `dnsttSettings`: backend type (`socks` or `ssh`) plus backend credentials
  (SOCKS user/password, or SSH user plus password and/or private key), and
  the transport mode: `transport` (`dnstt`, `vaydns` or `slipstream`,
  empty means `dnstt`), `dnsttCompat`, `recordType`, `clientIdSize`,
  `maxQnameLen`, `idleTimeoutSeconds`, `keepaliveSeconds` (`0`/empty =
  mode default; see the table above) for dnstt/vaydns, and `cert`,
  `authoritative`, `congestionControl`, `keepAliveIntervalMs` for
  SlipStream (see "SlipStream mode"). Stored Stage 1 profiles have none of
  the new keys and keep working as DNSTT-compat; no storage migration.
- `bootstrapResolvers`: default `["1.1.1.1"]`; a managed resolver profile is
  attached on import, like Soar.
- Settings preset: `settings-dnstt-preset`, "DNSTT proxy" (JSON only — TOML
  export is rejected, like Soar).

## Expected behaviour

- TCP only. The local listener is an authenticated SOCKS5 proxy on
  loopback (`127.0.0.1:10887` by default, not Soar's 10886); BIND and UDP
  ASSOCIATE are rejected. In TUN mode, UDP is blocked the same way as for
  Soar: browsers use HTTPS over TCP and DNS is resolved over HTTPS inside
  the tunnel.
- Slow. The first connection takes many seconds. The helper rebuilds the
  session on failure, rotates the resolver after 3 failures, and only opens
  the local SOCKS listener after a backend probe (dial
  `www.gstatic.com:80` through the tunnel) succeeds. It then prints
  `DNSTT_READY authenticated=1 probe=1` and
  `WD_PROGRESS phase=connected percent=100`.
- Resolver chain: profile resolvers, then system resolvers, then the
  fallbacks `8.8.8.8:53` and `1.1.1.1:53`.
- Scanner: at most 8 workers, pause is not supported, cancel is available.
  Each resolver is probed with the backend check. SlipStream profiles
  cannot be scanned (see "SlipStream mode").
- Parallel preset tests do not apply to DNSTT (same rejection as Soar).

## Regression guard

A Stage 1 profile (no transport or wire fields) must render the exact
DNSTT-compat preset. The guard lives in two places:
`TestStage1ConfigDefaultsToCompatPreset` in `Dnstt/main_test.go` (a Stage 1
wrapper config resolves to `DnsttCompat=true`, TXT, 8-byte ClientID,
253-byte QNAME, 2m idle, 10s keep-alive) and
`TestStage1ProfileRendersCompatPreset` in
`desktop/internal/storm/dnstt_config_test.go` (the desktop renders
transport `dnstt` with every wire field at its zero/default). SlipStream is
guarded the same way: `TestSlipstreamConfigPassesWithoutPubkey`,
`TestSlipstreamJSONConfigRoundTrips` and
`TestSlipstreamProfileRendersSlipstreamKeys` cover the wrapper config, the
link round-trip (JSON form) and the desktop render.
