#!/bin/bash
# =================================================================
#              MADMIN - Release index signing (offline machine)
# =================================================================
#   bash scripts/sign-index.sh [--yes] index.draft.json <private-key.pem>
#
# The draft comes from the manager (Release → Indice firmato → Esporta
# bozza): check it, change what needs changing (channel, security, fixes,
# supported_until, withdrawn), then sign it here with the release key. It
# writes index.json and index.json.sig next to the draft: the two files to
# upload to the manager (Carica indice firmato).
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
KEY="${2:?private key (.pem)}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROTOCOL="$HERE/../backend/core/manager/protocol.py"
OUT_DIR="$(dirname "$IN")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Exactly the bytes that get signed
cp "$IN" "$WORK/index.json"
python3 -I - "$PROTOCOL" "$WORK/index.json" <<'PY'
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("protocol", sys.argv[1])
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
try:
    idx = p.parse_index(open(sys.argv[2], "rb").read())
except p.ReleaseIndexError as e:
    sys.exit(f"Draft refused: {e}")
if p.index_expired(idx):
    sys.exit("Draft refused: already expired")
print(f"serial {idx['serial']}, issued {idx['issued_at']}, expires {idx['expires']}")
print(f"{'release':<34} {'channel':<9} {'security':<8} {'fixes':>5}  supported_until  withdrawn")
for e in idx["releases"]:
    print(f"{e['release_id']:<34} {e['channel']:<9} {e['security']:<8} {len(e['fixes']):>5}  "
          f"{e['supported_until']:<15}  {'YES' if e['withdrawn'] else ''}")
PY
if [ "$YES" != "true" ]; then
    read -r -p "Sign this index? [y/N] " ans
    [[ "$ans" =~ ^[yY]$ ]] || exit 1
fi

openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$WORK/index.json" -out "$WORK/index.json.sig"
openssl pkey -in "$KEY" -pubout -out "$WORK/pub.pem"
openssl pkeyutl -verify -pubin -inkey "$WORK/pub.pem" -rawin -in "$WORK/index.json" \
    -sigfile "$WORK/index.json.sig" >/dev/null

cp "$WORK/index.json" "$OUT_DIR/index.json.part"
cp "$WORK/index.json.sig" "$OUT_DIR/index.json.sig.part"
chmod 644 "$OUT_DIR/index.json.part" "$OUT_DIR/index.json.sig.part"
mv "$OUT_DIR/index.json.part" "$OUT_DIR/index.json"
mv "$OUT_DIR/index.json.sig.part" "$OUT_DIR/index.json.sig"
echo "Signed: $OUT_DIR/index.json + index.json.sig"
echo "Key: $(openssl pkey -pubin -in "$WORK/pub.pem" -outform DER | sha256sum | cut -c1-16)"
