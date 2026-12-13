#!/bin/bash
# =================================================================
#     MADMIN - shared by sign-release.sh and sign-index.sh (sourced)
# =================================================================
# The passphrase of an encrypted key is asked once and handed to every
# openssl call through the environment of this process only (never a file,
# never the command line); unset on exit.
# Needs: KEY (private key path), WORK (private temp dir).
# =================================================================

SIGN_PASSIN=()

sign_unlock() {
    if grep -q "ENCRYPTED" "$KEY"; then
        read -r -s -p "Passphrase of $(basename "$KEY"): " MADMIN_SIGN_PASS
        echo
        export MADMIN_SIGN_PASS
        SIGN_PASSIN=(-passin env:MADMIN_SIGN_PASS)
    fi
    # The public half, to check every signature before a file is handed out
    openssl pkey -in "$KEY" ${SIGN_PASSIN[@]+"${SIGN_PASSIN[@]}"} -pubout -out "$WORK/pub.pem"
}

# sign_file <data> <signature out>: Ed25519 over the exact bytes, checked
sign_file() {
    openssl pkeyutl -sign -inkey "$KEY" ${SIGN_PASSIN[@]+"${SIGN_PASSIN[@]}"} -rawin -in "$1" -out "$2"
    openssl pkeyutl -verify -pubin -inkey "$WORK/pub.pem" -rawin -in "$1" -sigfile "$2" >/dev/null
}

sign_key_id() {
    openssl pkey -pubin -in "$WORK/pub.pem" -outform DER | sha256sum | cut -c1-16
}

sign_lock() {
    unset MADMIN_SIGN_PASS
}
