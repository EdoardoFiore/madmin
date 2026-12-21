#!/bin/bash
# =================================================================
#     MADMIN - shared by sign-release.sh and sign-index.sh (sourced)
# =================================================================
# Signs with one or more release keys (Ed25519, ML-DSA). One Ed25519 key:
# the raw signature (the only form updaters before MADMIN 2.52.0 read).
# Several keys, or ML-DSA: the MADMIN-SIG container, one signature per key
# (protocol "Release signatures", backend/core/manager/protocol.py). An
# instance that trusts keys of two algorithms needs a signature of each.
#
# The passphrase of each encrypted key is asked once (the previous one is
# tried first) and handed to openssl through the environment of this
# process only (never a file, never the command line); unset on exit.
# Needs: KEYS (array of private key paths), WORK (private temp dir),
# PROTOCOL (backend/core/manager/protocol.py), python3, openssl.
# =================================================================

SIGN_PASSIN=()

sign_unlock() {
    local i key last=""
    for i in "${!KEYS[@]}"; do
        key="${KEYS[$i]}"
        [ -f "$key" ] || { echo "Key not found: $key" >&2; exit 1; }
        SIGN_PASSIN[i]=""
        if grep -q "ENCRYPTED" "$key"; then
            if [ -n "$last" ] && openssl pkey -in "$key" -passin "env:$last" -noout 2>/dev/null; then
                export "MADMIN_SIGN_PASS_$i=${!last}"
            else
                read -r -s -p "Passphrase of $(basename "$key"): " "MADMIN_SIGN_PASS_$i"
                echo
                export "MADMIN_SIGN_PASS_$i"
            fi
            last="MADMIN_SIGN_PASS_$i"
            SIGN_PASSIN[i]="env:MADMIN_SIGN_PASS_$i"
        fi
        # The public half, to check every signature before a file is handed out
        if [ -n "${SIGN_PASSIN[$i]}" ]; then
            openssl pkey -in "$key" -passin "${SIGN_PASSIN[$i]}" -pubout -out "$WORK/pub$i.pem"
        else
            openssl pkey -in "$key" -pubout -out "$WORK/pub$i.pem"
        fi
    done
    # Every key must be one the instances can trust
    python3 -I - "$PROTOCOL" "$WORK" "${#KEYS[@]}" <<'PY'
import base64, importlib.util, re, sys
spec = importlib.util.spec_from_file_location("protocol", sys.argv[1])
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
for i in range(int(sys.argv[3])):
    pem = open(f"{sys.argv[2]}/pub{i}.pem").read()
    der = base64.b64decode("".join(re.search(r"-----BEGIN PUBLIC KEY-----(.+?)-----END", pem, re.S).group(1).split()))
    alg = p.key_algorithm(der)
    if alg is None:
        sys.exit(f"Key {i + 1}: not an Ed25519 or ML-DSA key")
    print(f"Key {i + 1}: {alg} {p.key_id(der)}")
PY
}

# sign_file <data> <signature out>: every key over the exact bytes, each
# signature checked, then the raw signature or the container
sign_file() {
    local i args=()
    for i in "${!KEYS[@]}"; do
        if [ -n "${SIGN_PASSIN[$i]}" ]; then
            openssl pkeyutl -sign -inkey "${KEYS[$i]}" -passin "${SIGN_PASSIN[$i]}" -rawin -in "$1" -out "$WORK/s$i"
        else
            openssl pkeyutl -sign -inkey "${KEYS[$i]}" -rawin -in "$1" -out "$WORK/s$i"
        fi
        openssl pkeyutl -verify -pubin -inkey "$WORK/pub$i.pem" -rawin -in "$1" -sigfile "$WORK/s$i" >/dev/null
        args+=("$WORK/pub$i.pem" "$WORK/s$i")
    done
    python3 -I - "$PROTOCOL" "$2" "${args[@]}" <<'PY'
import base64, importlib.util, re, sys
spec = importlib.util.spec_from_file_location("protocol", sys.argv[1])
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
items = []
for pub, sig in zip(sys.argv[3::2], sys.argv[4::2]):
    pem = open(pub).read()
    der = base64.b64decode("".join(re.search(r"-----BEGIN PUBLIC KEY-----(.+?)-----END", pem, re.S).group(1).split()))
    items.append((p.key_algorithm(der), p.key_id(der), open(sig, "rb").read()))
raw = p.build_signatures(items)
p.parse_signatures(raw)          # what the verifiers will read
open(sys.argv[2], "wb").write(raw)
PY
}

sign_key_id() {
    local i ids=()
    for i in "${!KEYS[@]}"; do
        ids+=("$(openssl pkey -pubin -in "$WORK/pub$i.pem" -outform DER | sha256sum | cut -c1-16)")
    done
    echo "${ids[*]}"
}

sign_lock() {
    local i
    for i in "${!KEYS[@]}"; do
        unset "MADMIN_SIGN_PASS_$i"
    done
}
