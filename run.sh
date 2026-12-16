#!/usr/bin/env bash
cd "$(dirname "$0")"
[ "$EUID" -ne 0 ] && exec sudo python3 venicut.py "$@"
exec python3 venicut.py "$@"