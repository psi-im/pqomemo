#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
target=$1
cargo_args=(--locked --release --target "$target")
cmake_args=()
prefix=
case "$target" in
  i686-win7-windows-gnu|x86_64-win7-windows-gnu)
    prefix="${target%%-*}-w64-mingw32-"
    cargo_args+=(-Zbuild-std=std,panic_unwind)
    cmake_args+=(-DCMAKE_SYSTEM_NAME=Windows -DCMAKE_C_COMPILER="${prefix}gcc-posix")
    ;;
  x86_64-unknown-linux-gnu) cmake_args+=(-DTEST_OPENSSL=ON) ;;
  *) exit 2 ;;
esac
cargo tree --locked --target "$target" -e normal,build --prefix none > dependencies.txt
if grep -E '^(boring|boring-sys|openssl|openssl-sys) ' dependencies.txt; then exit 1; fi
cargo rustc "${cargo_args[@]}" -- --print native-static-libs
pkg="$PWD/target/package-$target"
mkdir -p "$pkg"/{lib/cmake/PQOmemo,include}
cp "target/$target/release/libpqomemo.a" "$pkg/lib/"
cp include/pqomemo.h "$pkg/include/"
cp cmake/PQOmemoConfig.cmake "$pkg/lib/cmake/PQOmemo/"
cp LICENSE README.md dependencies.txt "$pkg/"
"${prefix}nm" -g "$pkg/lib/libpqomemo.a" > target/symbols.txt
if grep -E ' (_?(__imp_)?_?)(SSL|EVP|OPENSSL)_' target/symbols.txt; then exit 1; fi
build="target/test-$target"
cmake -S tests -B "$build" -DCMAKE_PREFIX_PATH="$pkg" "${cmake_args[@]}"
cmake --build "$build"
if [[ -z $prefix ]]; then
    "$build/roundtrip"
    "$build/coexist"
else
    cp "$build/roundtrip.exe" "$pkg/"
    "${prefix}objdump" -p "$pkg/roundtrip.exe" > "$pkg/imports.txt"
    grep 'DLL Name' "$pkg/imports.txt"
    grep -q SystemFunction036 "$pkg/imports.txt"
    if grep -Ei 'bcryptprimitives|ProcessPrng|WaitOnAddress|WakeByAddress|GetSystemTimePreciseAsFileTime|GetTempPath2W|SetThreadDescription|CreateFile2|libcrypto|libssl|libstd-|winpthread' "$pkg/imports.txt"; then exit 1; fi
fi
