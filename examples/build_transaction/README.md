# Example: Build and Sign a Transaction

This example shows how to use the __libcardano__ library to build, balance, and sign a simple payment transaction: one UTxO in, a payment output, and a change output back to the wallet. The fee is computed from the serialized transaction size and deducted from the change. The program prints the fee, the transaction ID, and the signed transaction CBOR that would be submitted to the network.

The transaction inputs in this example (seed phrase, UTxO, and addresses) match the libcardano test vectors, so the program runs without any chain access. In a real application the UTxO set and current slot come from a chain query (e.g., cardano-cli, Ogmios, or Blockfrost), which is also how the signed CBOR gets submitted.

## Build
Build the example as part of the top-level libcardano build using the `BUILD_LIBCARDANO_EXAMPLES` flag.

    cmake -B build/ -S . -DBUILD_LIBCARDANO_EXAMPLES=ON
    cmake --build build/ --parallel 4

## Run
Run the example as shown (replace `build` with your build directory if differently named).

    ./build/bin/buildtransaction
