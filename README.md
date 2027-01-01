# pqomemo

Experimental C ABI for the [Monocles libsignal fork](https://codeberg.org/monocles/pq-omemo-2).
The pinned protocol crate handles hybrid device signatures, PQXDH and session
ratcheting. This library wraps 32-byte message keys. The application implements
XMPP, SCE, payload encryption, device trust, policy and durable storage.
This is an integration prototype. Interoperability with Monocles has not yet
been tested. Do not use it for production messages.

## Build and consume

Install rustup, protoc, GCC and CMake. The extra Linux coexistence test uses libssl-dev. Use the pinned nightly with rust-src.
On Ubuntu the cross builds use gcc-mingw-w64-i686-posix and
gcc-mingw-w64-x86-64-posix.

```sh
rustup toolchain install "$(cat rust-toolchain)" --profile minimal --component rust-src,rustfmt
bash ci/build.sh x86_64-unknown-linux-gnu
bash ci/build.sh i686-win7-windows-gnu
bash ci/build.sh x86_64-win7-windows-gnu
```

Point CMAKE_PREFIX_PATH at the matching target/package-* directory or extracted
CI artifact. Consumers need only a compatible C/C++ toolchain and system
libraries. See [the test project](tests/CMakeLists.txt).

```cmake
find_package(PQOmemo CONFIG REQUIRED)
target_link_libraries(myapp PRIVATE PQOmemo::PQOmemo)
```

CI builds the Rust standard library for the Win7 targets and screens PE imports
for known incompatible APIs. Windows Server 2022 runs both test executables.
Actual Windows 7 compatibility still requires a run on that OS.

## Integration contract

See [pqomemo.h](include/pqomemo.h) and the [round trip](tests/roundtrip.c).
Use canonical bare UTF-8 JIDs. Pass the complete signed KEM manifest in document
order, a randomly selected one-time EC key and the verified peer identity.
Pin both public keys. A session record belongs exclusively to that local/remote
device and identity pair. Invalidate it on any key change. Never accept identity
material learned from untrusted packets as a replacement for a pin.

Serialize calls per session. Commit returned session state, consumed one-time
keys and replay history atomically before publishing ciphertext or releasing
plaintext. Track last-resort KEM reuse by KEM ID, signed prekey ID and sender
base key across sessions. The in-memory stores last for one call. Callers must
retain needed retired keys and supply matching private records on receipt.
Outstanding result fields expire at pq_free, which wipes the returned buffers.
Input lengths are limited to 16 MiB per field and lists to 65536 entries.
Apply tighter stanza and resource limits before calling the API.

AGPL-3.0-only. See LICENSE and Cargo.lock for the pinned source dependencies.

## Linux shared library and Ubuntu packaging

Install `libpqomemo-dev` to build a consumer with the CMake target above.
The runtime package is `libpqomemo0` (SONAME `libpqomemo.so.0`). Both
Ubuntu packages use the system Rust compiler during the library build only.
The Windows, macOS and portable Linux archives remain static.
CI also runs the same C consumer on MSVC x64 and macOS (Intel and Apple Silicon).
The three additional v0.1.0 archives have individual SHA-256 digests on GitHub.
The original SHA256SUMS is unchanged. Subsequent releases include all SDKs in SHA256SUMS.

Prepare a signed-off tag for Launchpad using the Psi PPA workflow or test
an unsigned source package locally from the repository root:

```sh
debian/prepare-source v0.1.0 noble 1~ubuntu24.04.1 out
dpkg-source -x out/*.dsc extracted
cd extracted
sudo apt-get build-dep .
dpkg-buildpackage -b -us -uc
```

Source preparation vendors Cargo.lock dependencies into the source archive.
Binary builds use frozen, offline Cargo. CI tests both the staged and installed
libraries with the C consumer. To publish a release, update Cargo.toml,
Cargo.lock, debian/changelog and ci/release-version together in a reviewed PR.
A change to ci/release-version on main publishes the tested assets after CI.
