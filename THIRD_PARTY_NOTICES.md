# Third-party notices

WhiteDNS Desktop contains independently licensed components. The WhiteDNS application license does not replace the licenses of those components.

## Lantern Soar

Soar is a project of **Lantern**, not an original WhiteDNS tunneling protocol.

- Original source: https://github.com/getlantern/soar
- Upstream version: v0.2.3, commit a8af533d82284f5e6ab13b706552596c108bacf2
- License: Apache License 2.0, retained in `Soar/third_party/soar/LICENSE` and distributed as `licenses/Soar-LICENSE.txt`.
- WhiteDNS modifications: `Soar/third_party/soar/WHITEDNS_CHANGES.md`.
- Wrapper and patched engine copied from official WhiteDNS Android 1.6.8, pinned in `vendor/soar.json`. These changes are WhiteDNS modifications, not an upstream Lantern release.

The Soar helper also uses Go and golang.org/x/crypto and golang.org/x/sys under their BSD-style licenses. Their full license texts are included in release packages under `licenses/`.

## VayDNS (DNSTT engine)

VayDNS is a fork of `dnstt` by net2share, used here only as a client
library in DNSTT-compat mode (default) and VayDNS-native mode.

- Original source: https://github.com/net2share/vaydns
- Upstream version: v0.2.8, commit a0ff70110d5e96686ab8f4c8e1c44cd09be07a75
- License: CC0-1.0, retained in `Dnstt/COPYING` and distributed as `licenses/DNSTT-LICENSE.txt`.
- Pinned in `vendor/dnstt.json`. The wrapper in `Dnstt/` is WhiteDNS code;
  VayDNS-native mode is exposed since Stage 2; SlipStream is exposed
  since Stage 3 (see below).

## SlipStream (DNSTT engine)

SlipStream is the third DNSTT transport, using the prebuilt
`slipstream-client` from Mygod/slipstream-rust as a child process of the
DNSTT wrapper (Windows x64 only).

- Original source: https://github.com/Mygod/slipstream-rust
- Upstream version: v0.1.1, commit c7b265c11dd13d6dfd601bc81d54d61ee9bdde23
- License: Apache-2.0, retained in `vendor/licenses/SlipStream-LICENSE.txt`
  and distributed as `licenses/SLIPSTREAM-LICENSE.txt`.
- Pinned in `vendor/slipstream.json`. Upstream is deprecated since
  2026-08-28 (discussion #111): Mygod stopped maintaining slipstream-rust
  and recommends MasterDNS. No new version to track.

## Other engines and desktop components

MasterDNS: https://github.com/masterking32/MasterDnsVPN — see the vendored `MasterDnsVPN` source and its license.

CottenDNS: https://github.com/TaJirax/cottenDNS — pinned in `vendor/cottendns.json`; see the vendored `CottenDNS` source and its license.

StormDNS: see the vendored `StormDNS` source and its license.

Wails: https://github.com/wailsapp/wails (MIT). Xray-core: https://github.com/XTLS/Xray-core (MPL-2.0), downloaded unmodified by the packaging scripts from its pinned official release.

Frontend and other Go dependency licenses remain those of their respective authors; exact versions are recorded in the lock files and Go module files.

## Resolver datasets

The Iranian resolver/range snapshots come from KevinNet DNS, commit a331430 (2026-05-26), under the MIT License. The complete attribution and permission notice is retained in `Soar/data/THIRD_PARTY.md` and included in release packages as `licenses/Soar-DATA-NOTICES.md`.

## CottenMax

CottenMax is an optional mode inside CottenDNS based on Lantern Soar v0.2.3. It uses the existing CottenDNS domain and credential. Its modified engine notice, Soar Apache-2.0 license, resolver dataset notices, and QUIC/QPACK license texts are distributed separately under `licenses/CottenMax-*`. The independent WhiteDNS Soar engine retains its own source pin and notices above.
