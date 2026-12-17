#!/usr/bin/env bash
# Public key must come from the deployment authority.
set -euo pipefail
[[ $# == 2 && $1 =~ ^[a-zA-Z0-9._:/-]+@sha256:[a-f0-9]{64}$ && $1 != -* && $2 == /* && -f $2 ]] || exit 2
cosign verify --key "$2" "$1" >/dev/null
printf '%s\n' "$1"
