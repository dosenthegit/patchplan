#!/bin/sh
# Use a locally configured OpenSSL 3 provider with Ed25519 support.
set -eu
umask 077
: "${PKCS11_PROVIDER:?Set provider name}" "${KEY_URI:?Set non-secret PKCS11 key URI}"
case "$KEY_URI" in *pin-value*) exit 2;; pkcs11:*) ;; *) exit 2;; esac
test ! -e "$2"
openssl pkeyutl -sign -rawin -provider default -provider "$PKCS11_PROVIDER" -inkey "$KEY_URI" -in "$1" -out "$2"
test "$(wc -c < "$2")" -eq 64
