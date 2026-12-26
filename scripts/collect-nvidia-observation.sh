#!/bin/bash -p
# Optional read-only driver observation. Raw XML and command stderr are discarded.
set -euo pipefail
umask 077

usage() {
    printf 'Usage: %s --output NEW_FILE [--model-runtime FILE] [--koda-bom FILE]\n' "$0" >&2
    exit 2
}

helper_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
collector="$helper_dir/koda-bom"
output=
models=
while [[ "$#" -gt 0 ]]; do
    [[ "$#" -ge 2 && -n "$2" ]] || usage
    case "$1" in
        --output) output=$2 ;;
        --model-runtime) models=$2 ;;
        --koda-bom) collector=$2 ;;
        *) usage ;;
    esac
    shift 2
done
[[ -n "$output" && -x "$collector" ]] || usage
[[ "$(uname -s)" == Linux ]] || usage
if ! command -v nvidia-smi >/dev/null || ! command -v timeout >/dev/null; then
    echo "nvidia-smi and timeout are required" >&2
    exit 2
fi
if [[ -e "$output" || -L "$output" ]]; then
    echo "Output already exists" >&2
    exit 2
fi
parent=$(CDPATH= cd -- "$(dirname -- "$output")" && pwd -P)
scratch=$(mktemp -d -- "$parent/.koda-nvidia.XXXXXXXX")
trap 'rm -rf -- "$scratch"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
"$collector" nvidia-observation --begin --output "$scratch/start.json"
capture_args=(--start "$scratch/start.json" --output "$scratch/observation.json")
if [[ -n "$models" ]]; then
    capture_args+=(--model-runtime "$models")
fi
if ! LC_ALL=C timeout -k 2s 25s nvidia-smi -q -x 2>/dev/null |
    "$collector" nvidia-observation "${capture_args[@]}"; then
    echo "NVIDIA observation was unavailable" >&2
    exit 2
fi
ln -T -- "$scratch/observation.json" "$parent/$(basename -- "$output")"
printf '%s\n' "$output"
