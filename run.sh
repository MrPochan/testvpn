#!/usr/bin/env bash
set -euo pipefail

project=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if (( EUID == 0 )); then
    printf 'Запустите тестер от обычного пользователя без sudo.\n' >&2
    exit 1
fi

if [[ ${1:-} == --help || ${1:-} == -h ]] && command -v python3 >/dev/null; then
    exec python3 "$project/vpn_check.py" "$@"
fi
missing=()
for dependency in python3 curl; do
    if ! command -v "$dependency" >/dev/null; then
        missing+=("$dependency")
    fi
done
if (( ${#missing[@]} )); then
    if command -v apt-get >/dev/null && command -v sudo >/dev/null; then
        sudo apt-get update
        sudo apt-get install -y -- "${missing[@]}"
    else
        printf 'Установите зависимости: %s\n' "${missing[*]}" >&2
        exit 1
    fi
fi

xray=$(command -v xray || true)
if [[ -z "$xray" ]]; then
    xray="$project/xray-core/xray"
    if [[ ! -x "$xray" ]]; then
        case "$(uname -s)/$(uname -m)" in
            Linux/x86_64) archive=Xray-linux-64.zip ;;
            Linux/aarch64|Linux/arm64) archive=Xray-linux-arm64-v8a.zip ;;
            *) printf 'Установите Xray-core для вашей платформы в PATH.\n' >&2; exit 1 ;;
        esac
        mkdir -p -- "$project/xray-core"
        temp_dir=$(mktemp -d "$project/xray-core/.install.XXXXXXXX")
        trap 'rm -rf -- "$temp_dir"' EXIT
        release=https://github.com/XTLS/Xray-core/releases/latest/download
        printf 'Загружаю Xray-core и проверяю SHA-256…\n' >&2
        for asset in "$archive" "$archive.dgst"; do
            curl -q --fail --silent --show-error --location --proto '=https' \
                --max-time 120 --output "$temp_dir/$asset" "$release/$asset"
        done
        python3 - "$temp_dir/$archive" "$temp_dir/$archive.dgst" "$temp_dir/xray" <<'PY'
import hashlib
import pathlib
import re
import shutil
import sys
import zipfile

archive, digest, binary = map(pathlib.Path, sys.argv[1:])
match = re.search(r"^SHA(?:2-256|-?256)\b[^\n]*?\b([0-9a-f]{64})\s*$",
                  digest.read_text(), re.IGNORECASE | re.MULTILINE)
with archive.open("rb") as source:
    calculated = hashlib.sha256()
    for chunk in iter(lambda: source.read(1024 * 1024), b""):
        calculated.update(chunk)
if not match or calculated.hexdigest() != match[1].lower():
    sys.exit("Не удалось подтвердить SHA-256 архива Xray.")
with zipfile.ZipFile(archive) as package, package.open("xray") as source, binary.open("xb") as target:
    shutil.copyfileobj(source, target)
binary.chmod(0o755)
PY
        "$temp_dir/xray" version >/dev/null
        mv -f -- "$temp_dir/xray" "$xray"
        rm -rf -- "$temp_dir"
        trap - EXIT
    fi
fi
exec python3 "$project/vpn_check.py" --xray "$xray" "$@"
