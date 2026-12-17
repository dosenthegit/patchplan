#!/usr/bin/env bash
# Compatibility entry point; no executable downloads from a Patchplan server.
printf '%s\n' 'Server bootstrap is disabled. Install from an independently verified local agent package (install.sh).' >&2
exit 2
