#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

seed=${JUDECCA:-./judeccaFIR}
host_cc=${HOST_CC:-cc}
win_cc=${WINDOWS_CC:-x86_64-w64-mingw32-gcc}
win_ld=${WINDOWS_LD:-x86_64-w64-mingw32-ld}
work=$(mktemp -d "${TMPDIR:-/tmp}/judecca-windows.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p dist/windows-x86_64

"$host_cc" -std=c11 -O2 tools/elf-to-coff.c -o "$work/elf-to-coff"
"$seed" compile-self compiler-self "$work/core"
extensions=(fir_surface_5tier fir_forge_self fir_shield_self fir_stdlib_self
            fir_pe_self fir_cli_tools_self fir_pkg_self fir_sync_self
            fir_json_http_self fir_arm64_self)
for i in "${!extensions[@]}"; do
    extensions[$i]="compiler-self/${extensions[$i]}.jud"
done
"$seed" compile-modules "$work/ext" "$work/extensions.o" "${extensions[@]}"

for group in core ext; do
    objects=("$work/$group/units/"*.o)
    for object in "${objects[@]}"; do
        "$work/elf-to-coff" "$object" "${object%.o}.obj"
    done
    "$win_ld" -r --no-insert-timestamp -o "$work/$group.obj" "$work/$group/units/"*.obj
done
"$win_cc" -O2 -c runtime/selfhost_driver.c -o "$work/driver.obj"
"$win_cc" -c runtime/selfhost_win_abi.S -o "$work/abi.obj"
"$win_cc" -static -municode -Wl,--no-insert-timestamp \
    "$work/driver.obj" "$work/core.obj" "$work/ext.obj" "$work/abi.obj" \
    -lws2_32 -lbcrypt -o dist/windows-x86_64/judeccaFIR.exe
