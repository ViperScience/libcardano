@page example-build-transaction Build and Sign a Transaction

This example builds, balances, and signs a simple payment transaction: one UTxO in, one payment output plus one change output back to the wallet. The result is the CBOR-serialized signed transaction, ready to be submitted to the network through a node or API service — libcardano builds and signs entirely offline; querying UTxOs and submitting the result are done through whatever chain access you have (e.g., cardano-cli, Ogmios, Blockfrost). A runnable version of this example is located in the repository at `examples/build_transaction/`.

The `cardano::TransactionBuilder` (an alias for the Babbage-era builder) provides a chainable interface for assembling the transaction body, computing fees, and collecting signatures. The minimum fee on Cardano is a linear function of the serialized transaction size (`a * size + b`), which depends on the change output, which in turn depends on the fee — so the builder's `balance` method resolves this iteratively: given the input values and a change address, it computes the minimum fee, adds the change output, and re-computes until the transaction is exactly balanced.

@cpp
#include <iostream>
#include <cardano/cardano.hpp>

auto main() -> int
{
    // Restore the wallet signing key and derive the first payment key:
    // m/1852H/1815H/0H/0/0 (see the wallet keys and addresses example).
    constexpr std::string_view seed_phrase =
        "exercise club noble adult miracle awkward problem olympic puppy "
        "private goddess piano fatal fashion vacuum";
    const auto mn =
        cardano::Mnemonic(seed_phrase, cardano::BIP39Language::English);
    const auto root_xsk = cardano::bip32_ed25519::PrivateKey::fromMnemonic(mn);

    using cardano::bip32_ed25519::HardenIndex;
    const auto payment_xsk = root_xsk.deriveChild(HardenIndex(1852))
                                 .deriveChild(HardenIndex(1815))
                                 .deriveChild(HardenIndex(0))
                                 .deriveChild(0)
                                 .deriveChild(0);

    // The UTxO being spent: the transaction ID and output index identify it
    // on-chain, and its value must be known to balance the transaction. This
    // information comes from a chain query (e.g., a node or indexer).
    const auto utxo_id = cardano::BASE16::decode(
        "38dc919ea976ac6e834bcbd46b27aecf5da496c311a085776873a4b9c01f733f"
    );
    constexpr uint64_t utxo_index = 0;
    constexpr uint64_t utxo_value = 9979652278;  // lovelace

    // Send 10 ADA to the recipient; the rest returns to the wallet as change.
    constexpr uint64_t amount = 10000000;  // lovelace
    const auto to_addr = cardano::BaseAddress::fromBech32(
        "addr_test1qz7aejw84hukpcuqeywa3mmdgt95vtzv5mqp278g4zeua6hg0h2the7quc"
        "aar36nrfntslk57xd7p4ulkgy52ds7ysqqjecqjf"
    );
    const auto change_addr = cardano::BaseAddress::fromBech32(
        "addr_test1qp2fg770ddmqxxduasjsas39l5wwvwa04nj8ud95fde7f70k6tew7wrnx0"
        "s4465nx05ajz890g44z0kx6a3gsnms4c4qq8ve0n"
    );

    // The transaction is only valid until this slot.
    constexpr uint64_t ttl = 13044029;

    // Build the transaction. Providing the input value and a change address
    // lets the builder balance the transaction itself: it computes the
    // minimum fee from the serialized size (here for one vkey witness) and
    // sends everything left over to the change address.
    auto tx_builder = cardano::TransactionBuilder();
    tx_builder.addInput(utxo_id, utxo_index, utxo_value)
        .addOutput(to_addr, amount)
        .setChangeAddress(change_addr)
        .setTtl(ttl)
        .balance(1)
        .sign(payment_xsk);

    // The serialized CBOR is what gets submitted to the network (via a node,
    // Ogmios, or a service like Blockfrost).
    const auto fee = tx_builder.getTransaction().transaction_body.fee;
    std::cout << "Fee:   " << fee << " lovelace" << std::endl;
    std::cout << "Tx ID: " << cardano::BASE16::encode(tx_builder.getID())
              << std::endl;
    std::cout << "CBOR:  " << cardano::BASE16::encode(tx_builder.serialize())
              << std::endl;

    return 0;
}
@endcpp

Running the program prints the computed fee, the transaction ID, and the CBOR-serialized signed transaction. Because the input UTxO and signing key are fixed, this output is reproducible:

@code{.txt}
Fee:   168493 lovelace
Tx ID: 7d77825f8ee220f4b541ea7b856aa35cea18a9d996e57c1f30ccc76a976b5015
CBOR:  84a4008182582038dc919ea976ac6e834bcbd46b27aecf5da496c311a085776873a4b9c01f733f000182a200583900bddcc9c7adf960e380c91dd8ef6d42cb462c4ca6c01578e8a8b3ceeae87dd4bbe7c0e63bd1c7531a66b87ed4f19be0d79fb20945361e2400011a00989680a20058390054947bcf6b760319bcec250ec225fd1ce63baface47e34b44b73e4f9f6d2f2ef387333e15aea9333e9d908e57a2b513ec6d762884f70ae2a011b00000002523a4009021a0002922d031a00c7093da1008182582040d883805bb6dca9bdbba85afbc6556b34447c9ddec81f463924b4a2b711128e58408e522994656741aa60d66d26d779414efc80857432c28c9929859d9eed0f8c3dd4319d7bda4d1963cc4d5568f386fc4c9c4588d6469647e1ad7c6dec1862780ff5f6
@endcode

A few details worth noting:

* **Inputs are spent whole.** A UTxO cannot be partially spent, which is why the transaction needs a change output back to the wallet. Everything not accounted for by outputs is claimed as the fee, so an unbalanced transaction silently overpays — `balance` guarantees inputs and outputs match exactly. If the leftover change is too small to form a valid output (below the era's minimum UTxO value), `balance` throws; passing `force = true` burns it as extra fee instead.
* **Signing.** `sign()` signs the transaction ID — the `blake2b_256` hash of the transaction body — and appends the signature to the witness set; call it once per required signing key (duplicate witnesses are removed). The number of witnesses passed to `balance` must match, since the witnesses are part of the serialized size the fee is computed from.
* **The TTL** (time to live) is the slot after which the transaction becomes invalid, obtained by adding a margin to the current slot from a chain query.
* **Manual fees.** For full control, skip `balance` and set everything explicitly: `calculateFee(numWitnesses)` returns the minimum fee for the current transaction contents, and `setFee` plus an explicit change output let you assemble the balanced body yourself.

The builder also supports rewards withdrawals (`addWithdrawal` with a `RewardsAddress`) and certificates — stake key registration, deregistration, and delegation (`addStakeRegistrationCertificate`, `addStakeDeregistrationCertificate`, `addStakeDelegationCertificate`), and pool registration and retirement (`addPoolRegistrationCertificate`, `addPoolRetirementCertificate`). These are added to the body the same chainable way before balancing and signing, and `balance` accounts for the associated deposits and refunds automatically. Native asset minting is not yet supported.
