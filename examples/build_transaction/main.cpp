// Copyright (c) 2026 Viper Science LLC
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
// THE SOFTWARE.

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
