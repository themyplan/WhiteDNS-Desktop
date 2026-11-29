"""Verify the pinned SlipStream prebuilt client embedded in a desktop app.

Mirrors verify-dnstt-package.py in simplified form, without `go version -m`:
slipstream-client is a prebuilt Rust binary, not a Go helper. Load the
vendor/slipstream.json pin, check the downloaded client exists and matches
the pinned exe size, confirm the client marker string is in it, and
confirm the client bytes are contained in the built desktop binary. On
any non-Windows target this is a no-op: SlipStream ships Windows x64 only.
"""
from pathlib import Path
import hashlib
import json
import sys

repo = Path(__file__).resolve().parents[2]
receipt = json.loads((repo / "vendor/slipstream.json").read_text())
pin = receipt["version"]
commit = receipt["commit"]

goos, arch = sys.argv[1:3]
if goos != "windows" or arch != "amd64":
    print(f"Skipping SlipStream check for {goos}/{arch} (Windows x64 only)")
    raise SystemExit(0)

helper = repo / "desktop/clients" / "slipstream-client-windows-amd64.exe"
if not helper.is_file():
    raise SystemExit("SlipStream client not found: " + str(helper))
raw = helper.read_bytes()
if len(raw) != receipt["exe_size_bytes"]:
    raise SystemExit(f"SlipStream client has the wrong size: {len(raw)} != {receipt['exe_size_bytes']}")
if b"slipstream-client - A high-performance covert channel over DNS (client)" not in raw:
    raise SystemExit("SlipStream client does not contain the slipstream-client marker")

app_dir = repo / "desktop/build/bin"
app = app_dir / "WhiteDNS Desktop.exe"
if raw not in app.read_bytes():
    raise SystemExit("Desktop app does not embed the SlipStream client")
print(f"Verified embedded slipstream-client-windows-amd64.exe at SlipStream {pin} ({commit})")
print("SlipStream client SHA256:", hashlib.sha256(raw).hexdigest())
