#!/bin/bash
# =================================================================
#                 MADMIN - Release signing (offline machine)
# =================================================================
#   bash scripts/sign-release.sh [--yes] [--index index.draft.json]
#        [--security auto|none|high|critical] [--no-fixes]
#        madmin-<id>.unsigned.tar <private-key.pem> [<private-key.pem> ...]
#
# Signs manifest.json with the release keys and writes madmin-<id>.release
# next to the input: the file to upload to the manager. Several keys (an
# Ed25519 and an ML-DSA one: hybrid) give one signature each, in the
# MADMIN-SIG container (sign-common.sh); each passphrase is asked once.
#
# --index: the draft exported by the manager (Release > Esporta bozza
# indice). The new release is added to it (channel candidate, the size and
# sha256 of the .release just written, supported for 6 months), issued now,
# valid INDEX_VALIDITY_DAYS, checked with the instances' rules and signed
# with the same keys: index.json and index.json.sig are written next to the
# .release. Upload the three files together (Release > Carica release).
# Needs python3, openssl (3.5 or later for ML-DSA), tar and the repository
# checkout (backend/core/manager/protocol.py).
#
# Fixes: the draft lists the vulnerabilities of the MADMIN venv the manager
# found on the instances (suggested_fixes, "Serve release MADMIN"). Those
# this release fixes (the python versions of its manifest) become the
# entry's fixes; the list itself is never signed. --no-fixes leaves the
# fixes empty. --security: auto (default) = critical or high when one of the
# fixes is, else none; or the level given.
#
# The manifest (and the index) are shown first: check version, build and
# payload hash against the build output before typing the passphrase.
# =================================================================
set -euo pipefail
umask 077

YES="false"
DRAFT=""
SECURITY="auto"
FIXES="true"
while [ $# -gt 0 ]; do
    case "$1" in
        --yes) YES="true" ;;
        --index) DRAFT="$2"; shift ;;
        --security) SECURITY="$2"; shift ;;
        --no-fixes) FIXES="false" ;;
        --*) echo "Unknown option: $1" >&2; exit 1 ;;
        *) break ;;
    esac
    shift
done
IN="${1:?unsigned release (.unsigned.tar)}"
shift
[ $# -ge 1 ] || { echo "private key(s) (.pem) missing" >&2; exit 1; }
KEYS=("$@")
case "$SECURITY" in auto|none|high|critical) ;; *) echo "--security: auto, none, high or critical" >&2; exit 1 ;; esac
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL="$HERE/../backend/core/manager/protocol.py"
WORK="$(mktemp -d)"
trap 'sign_lock 2>/dev/null; rm -rf "$WORK"' EXIT
# shellcheck source=sign-common.sh
. "$HERE/sign-common.sh"

[ -f "$PROTOCOL" ] || { echo "Needs the repository checkout ($PROTOCOL)" >&2; exit 1; }
NAMES="$(tar -tf "$IN" | sort | tr '\n' ' ')"
[ "$NAMES" = "manifest.json payload.tar.gz " ] || { echo "Not an unsigned release: $NAMES" >&2; exit 1; }
tar -xf "$IN" -C "$WORK" manifest.json
cat "$WORK/manifest.json"
if [ -n "$DRAFT" ]; then
    [ -f "$DRAFT" ] || { echo "Index draft not found: $DRAFT" >&2; exit 1; }
    # The fixes of this release and its security level, shown before signing
    python3 -I - "$PROTOCOL" "$DRAFT" "$WORK/manifest.json" "$SECURITY" "$FIXES" "$WORK/fixes.json" <<'PY'
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("protocol", sys.argv[1])
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
draft, manifest, security, use_fixes, out = sys.argv[2:7]
try:
    index = json.load(open(draft))
except ValueError:
    sys.exit("Index draft not readable (JSON)")
m = json.load(open(manifest))
suggested = p.suggested_fixes(index.get(p.DRAFT_SUGGESTED) if isinstance(index, dict) else None)
fixes = []
if use_fixes != "true":
    print("Fixes: none (--no-fixes)")
elif not isinstance(m.get("python"), dict):
    print("Fixes: none (the manifest has no python versions: built before MADMIN 2.51.0)")
else:
    fixes = p.fixes_for(suggested, m["python"])
    print(f"Fixes: {len(fixes)} of the {len(suggested)} MADMIN venv vulnerabilities the manager found")
    for f in fixes:
        print(f"  {f['severity']:9} {f['id']:24} {f['component']}")
    left = sorted({s["component"] for s in suggested} - {f["component"] for f in fixes})
    if left:
        print(f"  not fixed by this release: {', '.join(c[len('python:'):] for c in left)}")
level = p.security_for(fixes) if security == "auto" else security
print(f"Index draft: {draft} (the release is added as candidate, security {level}"
      f"{' from its fixes' if security == 'auto' else ''})")
json.dump({"fixes": fixes, "security": level}, open(out, "w"))
PY
fi
if [ "$YES" != "true" ]; then
    read -r -p "Sign this release? [y/N] " ans
    [[ "$ans" =~ ^[yY]$ ]] || exit 1
fi

sign_unlock
sign_file "$WORK/manifest.json" "$WORK/manifest.json.sig"

RELEASE_ID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["release_id"])' "$WORK/manifest.json")"
OUT_DIR="$(dirname "$IN")"
OUT="$OUT_DIR/madmin-$RELEASE_ID.release"
cp "$IN" "$OUT.part"
tar -rf "$OUT.part" -C "$WORK" manifest.json.sig
chmod 644 "$OUT.part"
mv "$OUT.part" "$OUT"
echo "Signed: $OUT"

if [ -n "$DRAFT" ]; then
    # The draft plus this release: exactly the bytes that get signed
    python3 -I - "$PROTOCOL" "$DRAFT" "$WORK/manifest.json" "$OUT" "$WORK/fixes.json" "$WORK/index.json" <<'PY'
import hashlib, importlib.util, json, os, sys
from datetime import datetime, timedelta, timezone
spec = importlib.util.spec_from_file_location("protocol", sys.argv[1])
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
draft, manifest, release, fixes_file, out = sys.argv[2:7]
try:
    index = json.load(open(draft))
except ValueError:
    sys.exit("Index draft not readable (JSON)")
m = json.load(open(manifest))
chosen = json.load(open(fixes_file))
# The manager's findings stay on the manager: never in a signed index
index.pop(p.DRAFT_SUGGESTED, None)
h = hashlib.sha256()
with open(release, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
now = datetime.now(timezone.utc).replace(microsecond=0)
z = lambda d: d.isoformat().replace("+00:00", "Z")
entries = [e for e in index.get("releases", []) if e.get("release_id") != m["release_id"]]
entries.append({
    "release_id": m["release_id"], "version": m["version"], "file_sha256": h.hexdigest(),
    "file_size": os.path.getsize(release), "channel": "candidate", "security": chosen["security"], "fixes": chosen["fixes"],
    "published_at": z(now), "supported_until": (now + timedelta(days=182)).date().isoformat(),
    "withdrawn": False,
})
index["releases"] = entries
index["issued_at"] = z(now)
index["expires"] = z(now + timedelta(days=p.INDEX_VALIDITY_DAYS))
raw = (json.dumps(index, indent=2) + "\n").encode()
try:
    idx = p.parse_index(raw)
except p.ReleaseIndexError as e:
    sys.exit(f"Index refused: {e}")
open(out, "wb").write(raw)
print(f"Index: serial {idx['serial']}, {len(idx['releases'])} releases, expires {idx['expires']}")
PY
    sign_file "$WORK/index.json" "$WORK/index.json.sig"
    for f in index.json index.json.sig; do
        cp "$WORK/$f" "$OUT_DIR/$f.part"
        chmod 644 "$OUT_DIR/$f.part"
        mv "$OUT_DIR/$f.part" "$OUT_DIR/$f"
    done
    echo "Signed: $OUT_DIR/index.json + index.json.sig"
fi
sign_lock
echo "Keys: $(sign_key_id)"
