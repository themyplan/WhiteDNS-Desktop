# DNSTT (Stage 1)

DNSTT carries TCP inside DNS queries and answers. The client sends queries
for names under a domain you control, through public DNS resolvers, and the
DNSTT server answers them. Traffic runs over KCP for reliability, Noise for
encryption, and smux so many connections share one tunnel. TCP only; UDP is
not supported.

This is Stage 1 only. It adds DNSTT as a fourth desktop engine next to
MasterDNS, CottenDNS and Soar, mirroring how Soar was added in 1.3.1.

## Choice

The original `dnstt` is deprecated and binaries-only, so it is not used.
The implementation uses the **VayDNS client library**
(`github.com/net2share/vaydns` v0.2.8, commit
`a0ff70110d5e96686ab8f4c8e1c44cd09be07a75`) in **DNSTT-compat mode**
(`DnsttCompat=true`), which speaks the original dnstt wire format and can
talk to original DNSTT servers. Pin: `vendor/dnstt.json`. License: CC0-1.0,
in `Dnstt/COPYING`, distributed as `licenses/DNSTT-LICENSE.txt`.

The wrapper lives in `Dnstt/main.go` (module `whitedns-dnstt`, Go 1.25).
No `go.sum` is committed: there is no Go toolchain on some build machines
by design, so the desktop Makefile runs `go mod tidy` before building in
CI (`dnstt-client-target`).

## What is exposed — and what is NOT (gating)

Stage 1 exposes exactly one transport and two backends:

- Transport: `dnstt` only. VayDNS-native mode, SlipStream and `masterdns`
  transports are rejected at import with a clear error.
- Backend: `socks` or `ssh` only. No shadowsocks backend, no custom backend.
- Wire values are fixed in the wrapper and appear nowhere else — no
  record-type, ClientID-size, QNAME, certificate or congestion controls in
  the config, the profile, or the UI:
  `DnsttCompat=true`, `RecordType="txt"`, `ClientIDSize=8`,
  `MaxQnameLen=253`, `IdleTimeout=2m`, `KeepAlive=10s`, `MaxStreams=128`.
- The DNSTT server forwards each tunnel stream to the one service it is
  set up for, usually a SOCKS5 proxy or an SSH server. The client speaks
  that protocol over the tunnel stream (SOCKS5 via `golang.org/x/net/proxy`,
  SSH via `golang.org/x/crypto/ssh` with `InsecureIgnoreHostKey`).

## dnst:// links

Spec: `dnst-url-spec` v1.0. Both forms are supported; both are parsed by
`desktop/internal/profiles/import.go`.

Human form:

```
dnst://<domain>/dnstt/<backend>?pubkey=<64-hex>&user=..&password=..#tag
```

Examples (the public keys below are synthetic example values):

```
dnst://t.example.com/dnstt/socks?pubkey=abababababababababababababababababababababababababababababababab#My DNSTT
dnst://t.example.com/dnstt/ssh?pubkey=abababababababababababababababababababababababababababababababab&user=mehmet#My DNSTT SSH
```

Base64-JSON form:

```
dnst://<base64url JSON {"tag", "transport":{"type":"dnstt","domain","pubkey"}, "backend":{"type","user","password","pk"}}>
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

## Profile fields

- One tunnel domain (at most 45 characters, lowercase ASCII).
- `encryptionKey`: the server public key, **64 hex digits** (32-byte
  Curve25519). Soar uses a base64 Ed25519 key instead — do not confuse them.
- `encryptionMethod`: always `0`.
- `dnsttSettings`: backend type (`socks` or `ssh`) plus backend credentials
  (SOCKS user/password, or SSH user plus password and/or private key).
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
  Each resolver is probed with the backend check.
- Parallel preset tests do not apply to DNSTT (same rejection as Soar).

## Stage 2 on-ramp

VayDNS builds on top of this same wrapper and library by flipping
`DnsttCompat` off and exposing the mode — not in this stage. When that
happens, the fixed values in `Dnstt/main.go` become the DNSTT-compat
preset, and the import parser's transport/backend rejections are the place
where the new modes are gated in.
