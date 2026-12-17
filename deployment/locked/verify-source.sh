#!/usr/bin/env bash
# Additional independent signature over the exact packet. No key discovery.
set -euo pipefail
[[ $# == 3 && -f $1 && -f $2 && -f $3 ]] || exit 2
cosign verify-blob --key "$(realpath "$1")" --bundle "$(realpath "$2")" "$(realpath "$3")"
