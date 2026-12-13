#!/bin/bash
# =================================================================
#              MADMIN - Release index signing (offline machine)
# =================================================================
#   bash scripts/sign-index.sh [--yes] index.draft.json <private-key.pem> [<private-key.pem> ...]
#
# For a change of the index without a new release: a promotion to stable,
# a withdrawal, a new end of support, or the renewal before it expires (a
# new release is added by sign-release.sh --index). The draft comes from the
# manager (Release → Indice firmato: Promuovi / Ritira / Esporta bozza):
# check it, change what needs changing (security, fixes, supported_until),
# then sign it here with the release key (passphrase asked once). It writes
# index.json and index.json.sig next to the draft: the two files to upload
# to the manager (Carica indice firmato). The manager's suggested_fixes
# (vulnerabilities found on the instances; a release the manager holds
# already has those it fixes in its entry) are dropped, never signed.
#
# The draft is checked with the same rules the manager and the instances
# apply (backend/core/manager/protocol.py, standard library only) and
# summarised before the passphrase is asked. Needs python3 and openssl.
# =================================================================
set -euo pipefail
umask 077

YES="false"
if [ "${1:-}" = "--yes" ]; then YES="true"; shift; fi
IN="${1:?index draft (.json)}"
shift
[ $# -ge 1 ] || { echo "private key(s) (.pem) missing" >&2; exit 1; }
KEYS=("$@")
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL="$HERE/../backend/core/manager/protocol.py"
OUT_DIR="$(dirname "$IN")"
WORK="$(mktemp -d)"
trap 'sign_lock 2>/dev/null; rm -rf "$WORK"' EXIT
# shellcheck source=sign-common.sh
. "$HERE/sign-common.sh"

# Exactly the bytes that get signed: the draft as it is, or without the
# manager's suggested_fixes (its findings never go into a signed index)
python3 -I - "$PROTOCOL" "$IN" "$WORK/index.json" <<'PY'
import importlib.util, json, sys, time
spec = importlib.util.spec_from_file_location("protocol", sys.argv[1])
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
raw = open(sys.argv[2], "rb").read()
try:
    data = json.loads(raw)
except ValueError:
    sys.exit("Draft refused: not readable (JSON)")
if isinstance(data, dict) and p.DRAFT_SUGGESTED in data:
    print(f"suggested_fixes: {len(p.suggested_fixes(data[p.DRAFT_SUGGESTED]))} found by the manager "
          f"(not signed: dropped)")
    del data[p.DRAFT_SUGGESTED]
    raw = (json.dumps(data, indent=2) + "\n").encode()
try:
    idx = p.parse_index(raw)
except p.ReleaseIndexError as e:
    sys.exit(f"Draft refused: {e}")
if p.index_expired(idx):
    sys.exit("Draft refused: already expired")
open(sys.argv[3], "wb").write(raw)
print(f"serial {idx['serial']}, issued {idx['issued_at']}, expires {idx['expires']}")
print(f"{'release':<34} {'channel':<9} {'security':<8} {'fixes':>5}  supported_until  withdrawn")
for e in idx["releases"]:
    print(f"{e['release_id']:<34} {e['channel']:<9} {e['security']:<8} {len(e['fixes']):>5}  "
          f"{e['supported_until']:<15}  {'YES' if e['withdrawn'] else ''}")
    for f in e["fixes"]:
        print(f"    {f['severity']:9} {f['id']:24} {f['component']}")
PY
if [ "$YES" != "true" ]; then
    read -r -p "Sign this index? [y/N] " ans
    [[ "$ans" =~ ^[yY]$ ]] || exit 1
fi

sign_unlock
sign_file "$WORK/index.json" "$WORK/index.json.sig"
sign_lock

cp "$WORK/index.json" "$OUT_DIR/index.json.part"
cp "$WORK/index.json.sig" "$OUT_DIR/index.json.sig.part"
chmod 644 "$OUT_DIR/index.json.part" "$OUT_DIR/index.json.sig.part"
mv "$OUT_DIR/index.json.part" "$OUT_DIR/index.json"
mv "$OUT_DIR/index.json.sig.part" "$OUT_DIR/index.json.sig"
echo "Signed: $OUT_DIR/index.json + index.json.sig"
echo "Keys: $(sign_key_id)"
