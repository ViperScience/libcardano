<img 
    style="display: block; 
           margin-left: auto;
           margin-right: auto;
           width: 60%;"
    src="docs/img/logo.png" 
    alt="libcardano logo">
</img>

# libcardano

A high-performance Software Development Kit (SDK) for the Cardano Blockchain written in modern C++.

**[Full API documentation →](https://viperscience.gitlab.io/libcardano/)** — class reference plus worked code examples (deriving an address from a mnemonic, generating stake pool keys and certificates, and more).

libcardano is an **offline** SDK: it focuses on key management, address derivation, and transaction construction, signing, and (de)serialization. It does **not** include node networking or chain synchronization — the signed transactions it produces are handed off for submission by your own node, wallet backend, or service. Ledger data structures span the Byron through Conway eras; the active transaction-building path currently targets the **Babbage** era (the Shelley implementation is retained for older eras).

## Features

- Simple API exposing Cardano functionality and data types
    - Mnemonic seed phrases: BIP-39 generation and restoration (all standard language lists)
    - HD wallets: BIP32-Ed25519 key derivation (CIP-1852), signing, and Daedalus-compatible key encryption
    - Addresses (CIP-19): Byron bootstrap plus Shelley base, enterprise, and rewards addresses
    - Transaction building (Babbage era): payments, rewards withdrawals, stake and pool certificates, automatic fee calculation and balancing (deposit and refund aware), and signing
    - Stake pool tooling: cold, VRF, and KES keys, operational certificates and issue counters, registration and retirement certificates
    - Threshold signatures (TSS): multi-party signing over BIP32-Ed25519 keys via additive or Shamir secret sharing key splits, producing standard Ed25519 signatures
    - Other ledger data structures e.g., certificates and block headers
- Encodings: Base16, Base58, Bech32
- Object serialization and de-serialization in CBOR formats
- Offline by design: no node connection or network access required
- Modern C++20

## Quick Start

The fastest way to start developing is with the bundled
[**Dev Container**](https://containers.dev/). It ships everything preinstalled —
a C++20 toolchain (GCC 14 + Clang), CMake, [`cpx`](https://github.com/ozacod/cpx)
with a bundled vcpkg, a system Botan 3 + OpenSSL (for the no-vcpkg path), the
[`just`](https://github.com/casey/just) task runner, and the `mold` linker — so
there is nothing to install on your host beyond the container runtime.

1. Clone the repository:

       git clone https://gitlab.com/viperscience/libcardano.git

2. Open the project in your dev-container-compatible editor and reopen it in the
   container when prompted.

3. Inside the container, build and test the library with a single command:

       just bb

That's it. `just bb` builds libcardano through cpx (CMake + vcpkg) in Debug and
runs the full test suite (use `just bbr` for an optimized Release build + test).
Run `just` on its own to list every available recipe. See
[Building with `just`](#building-with-just) for the complete recipe reference.

## Basic Usage

Libcardano is designed to be a simple plugin for modern C++ applications that require Cardano blockchain functionality.
In your C++ code simply add `#include <cardano/cardano.hpp>` and then use library objects and methods within the `cardano` namespace.
Finally, link against libcardano during build using one of the methods outlined below.
For API reference and end-to-end code examples, see the [full API documentation](https://viperscience.gitlab.io/libcardano/).

### CMake via Git submodule
Add libcardano as a submodule to an existing cmake project and then add the libcardano directory, e.g., `add_subdirectory(./libcardano)`, which provides the target `cardano::cardano` for linking.

    add_subdirectory(./libcardano)
    target_link_libraries(${PROJECT_NAME} PRIVATE cardano::cardano)

### CMake via find\_package
If previously built and installed on your system using the provided CMake configuration, libcardano may be included in your own CMake projects via `find_package(cardano)`.

    find_package(cardano)
    target_link_libraries(${PROJECT_NAME} PRIVATE cardano::cardano)

### CMake via FetchContent
Libcardano is fully compatible with CMake FetchContent.

    FetchContent_Declare(
      libcardano
      GIT_REPOSITORY https://gitlab.com/viperscience/libcardano.git
      GIT_TAG 3e6748857439797d53e31d0ba613be82e650ae40
    )
    FetchContent_MakeAvailable(libcardano)

    target_link_libraries(${PROJECT_NAME} PRIVATE cardano::cardano)

## Building from Source

Obtain the source code and change to the project directory.

    git clone https://gitlab.com/viperscience/libcardano.git
    cd libcardano

Building requires a **C++20 toolchain** (GCC 14+ or a recent Clang) and
**CMake 3.25+**. Linux is the primary supported and CI-tested platform; the
build is also configured for MSVC, but other platforms are not regularly
exercised.

libcardano resolves its remaining dependencies one of two ways, and the system
prerequisites differ between them:

- **CMake + vcpkg** (the default, driven by [`cpx`](https://github.com/ozacod/cpx)) —
  vcpkg supplies *every* dependency, **including Botan and OpenSSL**, so nothing
  beyond the toolchain, CMake, and vcpkg/cpx needs to be installed on the system.
- **CMake + FetchContent** (no vcpkg) — only **Botan 3** and **OpenSSL**
  development libraries must be present on the system; every other dependency is
  fetched automatically by CMake at configure time.

The [Quick Start](#quick-start) Dev Container provides everything for both paths
— if you build outside the container, install the prerequisites for whichever
path you use (or see the [`.devcontainer/Dockerfile`](.devcontainer/Dockerfile)
for reference).

### Building with `just`

A [`justfile`](justfile) wraps the build/test workflow. The default recipes use
[`cpx`](https://github.com/ozacod/cpx) (CMake + vcpkg); a parallel set of
pure-CMake recipes (dependencies via FetchContent, no vcpkg) is also provided.

    just bb     # Debug build + test via cpx (CMake + vcpkg)
    just bbr    # Release (-O3) build + test via cpx (CMake + vcpkg)

Additional cpx recipes: `cpx-build` (Release build only), `cpx-test-fetchcontent`
(Release build + test without vcpkg), and `cpx-clean`.

The pure-CMake recipes build without vcpkg, resolving dependencies via
FetchContent. They are also what `just install` uses, since cpx has no install
step:

    just build      # Release build (library + examples)
    just test       # build, then run the full test suite
    just install    # test, then install system-wide (uses sudo)

Run `just` (or `just --list`) to see every recipe.

### Building with CMake directly

If you would rather not use `just`, invoke CMake yourself. The example programs
are built only when `BUILD_LIBCARDANO_EXAMPLES=ON`:

    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DBUILD_LIBCARDANO_EXAMPLES=ON
    cmake --build build --parallel 8
    ctest --test-dir build --output-on-failure
    cmake --install build

### Building with Docker

A Docker build is also provided, which compiles, tests, and installs the library
in a self-contained image:

    docker build -t libcardano:latest .

### Dependencies
Libcardano depends on the following external libraries. As described in
[Building from Source](#building-from-source), these are supplied by vcpkg (the
default path) or, where a FetchContent fallback exists, fetched automatically by
CMake at configure time. Botan and OpenSSL must be provided by vcpkg or the
system. See the respective project documentation for installation instructions.

* [Botan-3](https://botan.randombit.net/): Crypto and TLS for Modern C++. Botan is used to provide a significant portion of cryptographic tooling in libcardano such as random number generation, hashing of all kinds, encryption/decryption. etc. Pinned to version 3.7.1 when supplied via vcpkg.
* [OpenSSL](https://www.openssl.org/): A robust, full-featured toolkit for general-purpose cryptography. Used as a dependency of the Botan library.
* [libsodium](https://github.com/IntersectMBO/libsodium): A modern, portable, easy to use crypto library. The Cardano fork of libsodium provides implementations of the VRF keys used in the protocol. The basic Ed25519 functions are also used in libcardano.
* [Libcppbor](https://gitlab.com/viperscience/libcppbor): A modern C++ CBOR parser and generator. This library was originally part of the Android source code but was forked by Viper Science team in order to add a CMake build system and further enhancements for integration with libcardano.
* [nlohmann/json](https://github.com/nlohmann/json): JSON for Modern C++. Used by libcardano to parse JSON data such as Ogmios UTxO output.

#### Testing Only Dependencies
* [Catch2](https://github.com/catchorg/Catch2): A unit testing framework for C++. Libcardano uses Catch2 for structuring unit tests, it is not included in the library.
* [Boost.Multiprecision](https://github.com/boostorg/multiprecision): Extended-precision arithmetic types for C++. Used only by the unit-test suite, it is not included in the library.

## License

libcardano is released under the **MIT License** — see [`LICENSE`](LICENSE) for
the full text. Bundled and fetched dependencies remain under their own
respective licenses.
