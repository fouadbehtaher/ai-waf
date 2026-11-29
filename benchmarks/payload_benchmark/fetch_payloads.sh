#!/usr/bin/env bash
# Download the public payload lists used by run_benchmark.py (SecLists, MIT license).
# Pinned to the commit recorded in PAYLOAD_SOURCES.txt so results are reproducible.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p payloads
REF="${SECLISTS_REF:-16f750cd4548d4508bab061f474cda9a63da00f6}"
B="https://raw.githubusercontent.com/danielmiessler/SecLists/$REF"
get() { curl -sfL -o "payloads/$(basename "$1")" "$B/$1"; echo "$1 $(wc -l < "payloads/$(basename "$1")") lines"; }
get Fuzzing/Databases/SQLi/Generic-SQLi.txt
get Fuzzing/XSS/robot-friendly/XSS-Jhaddix.txt
get Fuzzing/LFI/LFI-Jhaddix.txt
get Fuzzing/command-injection-commix.txt
get Discovery/Web-Content/common.txt
get Usernames/Names/names.txt
