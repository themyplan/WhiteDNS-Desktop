"""Verify the pinned DNSTT inputs and exact helper embedded in a desktop app.

Mirrors verify-cottendns-package.py in simplified form: load the
vendor/dnstt.json pin, check the built helper exists, confirm `go version -m`
shows module whitedns-dnstt with the right GOOS/GOARCH, and confirm the
helper bytes are contained in the built desktop binary. Also asserts the
"WhiteDNS DNSTT engine" marker string is in the helper.
"""
from pathlib import Path
import hashlib
import json
import subprocess
import sys

repo = Path(__file__).resolve().parents[2]
receipt = json.loads((repo / "vendor/dnstt.json").read_text())
pin = receipt["version"]
commit = receipt["commit"]

goos, arch = sys.argv[1:3]
helper_name = f"dnstt-client-{goos}-{arch}" + (".exe" if goos == "windows" else "")
helper = repo / "desktop/clients" / helper_name
if not helper.is_file():
    raise SystemExit("DNSTT helper not found: " + str(helper))
metadata = subprocess.check_output(["go", "version", "-m", str(helper)], text=True)
required = {"\tpath\twhitedns-dnstt", "\tbuild\tGOOS=" + goos, "\tbuild\tGOARCH=" + arch}
if not required.issubset(set(metadata.splitlines())):
    raise SystemExit("DNSTT helper has the wrong build target: " + metadata)
raw = helper.read_bytes()
if b"WhiteDNS DNSTT engine" not in raw:
    raise SystemExit("DNSTT helper does not contain the WhiteDNS DNSTT engine marker")
if b"github.com/net2share/vaydns" not in raw:
    raise SystemExit("DNSTT helper does not contain the VayDNS client library")

app_dir = repo / "desktop/build/bin"
if goos == "darwin":
    app = app_dir / "WhiteDNS Desktop.app/Contents/MacOS/WhiteDNS Desktop"
elif goos == "windows":
    app = app_dir / "WhiteDNS Desktop.exe"
else:
    app = app_dir / "WhiteDNS Desktop"
if raw not in app.read_bytes():
    raise SystemExit("Desktop app does not embed the freshly built DNSTT helper")
print(f"Verified embedded {helper_name} at VayDNS {pin} ({commit})")
print("DNSTT helper SHA256:", hashlib.sha256(raw).hexdigest())
