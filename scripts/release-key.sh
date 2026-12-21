#!/bin/bash
# =================================================================
#                 MADMIN - Release signing key
# =================================================================
#   bash scripts/release-key.sh [--alg ed25519|ml-dsa-65|ml-dsa-87|ml-dsa-44] <name>
#
# Creates a key pair for signing releases (see docs/RELEASING.md):
#   <name>.key.pem   private key, encrypted with a passphrase (asked twice).
#                    Never on a networked disk, never in the repository.
#   <name>.pub.pem   public key: commit it in scripts/release-keys/ so that
#                    instances trust releases signed with this key.
#
# --alg: ed25519 (default) or ML-DSA (FIPS 204, post-quantum; needs
# OpenSSL 3.5 or later). Instances that trust keys of both algorithms
# accept a release only when it carries a signature of each (hybrid):
# sign with both (sign-release.sh ... ed25519.key.pem ml-dsa.key.pem).
# =================================================================
set -euo pipefail
umask 077

ALG="ed25519"
if [ "${1:-}" = "--alg" ]; then
    ALG="${2:?--alg needs a value}"
    shift 2
fi
case "$ALG" in
    ed25519) OSSL_ALG="ed25519" ;;
    ml-dsa-44|ml-dsa-65|ml-dsa-87) OSSL_ALG="$(echo "$ALG" | tr 'a-z' 'A-Z')" ;;
    *) echo "--alg: ed25519, ml-dsa-44, ml-dsa-65 or ml-dsa-87" >&2; exit 1 ;;
esac
if [ "$ALG" != "ed25519" ] && ! openssl list -signature-algorithms 2>/dev/null | grep -qi "$OSSL_ALG"; then
    echo "$ALG needs OpenSSL 3.5 or later ($(openssl version))" >&2
    exit 1
fi

NAME="${1:?key name, e.g. primary or reserve}"
[ ! -e "$NAME.key.pem" ] || { echo "$NAME.key.pem already exists" >&2; exit 1; }
openssl genpkey -algorithm "$OSSL_ALG" -aes-256-cbc -out "$NAME.key.pem"
openssl pkey -in "$NAME.key.pem" -pubout -out "$NAME.pub.pem"
chmod 644 "$NAME.pub.pem"
echo "Algorithm:   $ALG"
echo "Private key: $NAME.key.pem (keep it offline)"
echo "Public key:  $NAME.pub.pem -> scripts/release-keys/$NAME.pem"
echo "Key id:      $(openssl pkey -pubin -in "$NAME.pub.pem" -outform DER | sha256sum | cut -c1-16)"
