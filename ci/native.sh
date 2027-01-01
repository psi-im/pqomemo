#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
target=$1
source=$2
root=$PWD
pkg="$root/target/package-$target"
build="$root/target/test-$target"
args=()
lib=libpqomemo.a
case "$target" in
  x86_64-pc-windows-msvc)
    lib=pqomemo.lib
    args+=(-A x64)
    ;;
  x86_64-apple-darwin|aarch64-apple-darwin)
    arch=${target%%-*}
    [[ $arch != aarch64 ]] || arch=arm64
    export MACOSX_DEPLOYMENT_TARGET=14.4
    args+=("-DCMAKE_OSX_ARCHITECTURES=$arch")
    ;;
  *) exit 2 ;;
esac
mkdir -p "$pkg"/{lib/cmake/PQOmemo,include}
(
    cd "$source"
    cargo tree --locked --target "$target" -e normal,build --prefix none > "$pkg/dependencies.txt"
    if grep -E '^(boring|boring-sys|openssl|openssl-sys) ' "$pkg/dependencies.txt"; then exit 1; fi
    cargo rustc --locked --release --target "$target" -- --print native-static-libs
    cp "target/$target/release/$lib" "$pkg/lib/"
    cp include/pqomemo.h "$pkg/include/"
    cp LICENSE README.md "$pkg/"
)
cp cmake/PQOmemoConfig.cmake "$pkg/lib/cmake/PQOmemo/"
cmake -S tests -B "$build" "-DCMAKE_PREFIX_PATH=$pkg" "${args[@]}"
cmake --build "$build" --config Release
if [[ $lib == pqomemo.lib ]]; then
    "$build/Release/roundtrip.exe"
else
    lipo "$pkg/lib/$lib" -verify_arch "$arch"
    "$build/roundtrip"
fi
tar -czf "pqomemo-$target.tar.gz" -C "$pkg" .
