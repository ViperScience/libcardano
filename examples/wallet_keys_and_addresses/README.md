# Example: Wallet Keys and Addresses

This example shows how to use the __libcardano__ library to create a wallet from scratch: generate a mnemonic seed phrase, derive the root key and the CIP-1852 account keys, and build the payment and rewards addresses. It also demonstrates deriving a fresh receiving address from the account public key alone (watch-only derivation).

## Build
Build the example as part of the top-level libcardano build using the `BUILD_LIBCARDANO_EXAMPLES` flag.

    cmake -B build/ -S . -DBUILD_LIBCARDANO_EXAMPLES=ON
    cmake --build build/ --parallel 4

## Run
Run the example as shown (replace `build` with your build directory if differently named).

    ./build/bin/walletkeysandaddresses

The program prints the generated 24-word seed phrase, the wallet's first receiving address, its rewards (stake) address, and the next receiving address derived from the account public key.
