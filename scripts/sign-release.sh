#!/bin/bash
# =================================================================
#                 MADMIN - Release signing (offline machine)
# =================================================================
#   bash scripts/sign-release.sh [--yes] [--index index.draft.json]
#        [--security none|high|critical] madmin-<id>.unsigned.tar <private-key.pem>
#
# Signs manifest.json with the Ed25519 release key and writes
# madmin-<id>.release next to the input: the file to upload to the manager.
# The passphrase is asked once.
#
# --index: the draft exported by the manager (Release > Esporta bozza
# indice). The new release is added to it (channel candidate, the size and
# sha256 of the .release just written, security as given, supported for
# 6 months), issued now, valid INDEX_VALIDITY_DAYS, checked with the
# instances' rules and signed with the same key: index.json and
# index.json.sig are written next to the .release. Upload the three files
# together (Release > Carica release). Needs python3 and the repository
# checkout (backend/core/manager/protocol.py); without --index only openssl
# and tar.
#
# The manifest (and the index) are shown first: check version, build and
# payload hash against the build output before typing the passphrase.
# =================================================================
set -euo pipefail
umask 077

YES="false"
DRAFT=""
SECURITY="none"
while [ $# -gt 2 ]; do
    case "$1" in
        --yes) YES="true" ;;
        --index) DRAFT="$2"; shift ;;
        --security) SECURITY="$2"; shift ;;
        *) echo "Unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done
IN="${1:?unsigned release (.unsigned.tar)}"
KEY="${2:?private key (.pem)}"
case "$SECURITY" in none|high|critical) ;; *) echo "--security: none, high or critical" >&2; exit 1 ;; esac
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL="$HERE/../backend/core/manager/protocol.py"
WORK="$(mktemp -d)"
trap 'unset MADMIN_SIGN_PASS; rm -rf "$WORK"' EXIT
# shellcheck source=sign-common.sh
. "$HERE/sign-common.sh"

NAMES="$(tar -tf "$IN" | sort | tr '\n' ' ')"
[ "$NAMES" = "manifest.json payload.tar.gz " ] || { echo "Not an unsigned release: $NAMES" >&2; exit 1; }
tar -xf "$IN" -C "$WORK" manifest.json
cat "$WORK/manifest.json"
if [ -n "$DRAFT" ]; then
    [ -f "$DRAFT" ] || { echo "Index draft not found: $DRAFT" >&2; exit 1; }
    [ -f "$PROTOCOL" ] || { echo "--index needs the repository checkout ($PROTOCOL)" >&2; exit 1; }
    echo "Index draft: $DRAFT (the release is added as candidate, security $SECURITY)"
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
    python3 -I - "$PROTOCOL" "$DRAFT" "$WORK/manifest.json" "$OUT" "$SECURITY" "$WORK/index.json" <<'PY'
import hashlib, importlib.util, json, os, sys
from datetime import datetime, timedelta, timezone
spec = importlib.util.spec_from_file_location("protocol", sys.argv[1])
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
draft, manifest, release, security, out = sys.argv[2:7]
try:
    index = json.load(open(draft))
except ValueError:
    sys.exit("Index draft not readable (JSON)")
m = json.load(open(manifest))
h = hashlib.sha256()
with open(release, "rb") as f:
    for chunk in iter(lambda: f.read(1 << 20), b""):
        h.update(chunk)
now = datetime.now(timezone.utc).replace(microsecond=0)
z = lambda d: d.isoformat().replace("+00:00", "Z")
entries = [e for e in index.get("releases", []) if e.get("release_id") != m["release_id"]]
entries.append({
    "release_id": m["release_id"], "version": m["version"], "file_sha256": h.hexdigest(),
    "file_size": os.path.getsize(release), "channel": "candidate", "security": security, "fixes": [],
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
echo "Key: $(sign_key_id)"
