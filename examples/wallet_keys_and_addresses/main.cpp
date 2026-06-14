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
    // Generate a fresh 24-word seed phrase. To restore an existing wallet
    // instead, construct the mnemonic from the phrase:
    //   auto mn = cardano::Mnemonic(seed_phrase, cardano::BIP39Language::English);
    const auto mn = cardano::Mnemonic::generate(24);
    for (const auto& word : mn.w()) std::cout << word << " ";
    std::cout << std::endl;

    // Derive the root private key from the mnemonic (Icarus scheme).
    const auto root_xsk = cardano::bip32_ed25519::PrivateKey::fromMnemonic(mn);

    // Derive the first account: m/1852H/1815H/0H
    using cardano::bip32_ed25519::HardenIndex;
    const auto account_xsk = root_xsk.deriveChild(HardenIndex(1852))
                                 .deriveChild(HardenIndex(1815))
                                 .deriveChild(HardenIndex(0));

    // Derive the first payment key (role 0) and the stake key (role 2).
    const auto payment_xsk = account_xsk.deriveChild(0).deriveChild(0);
    const auto stake_xsk = account_xsk.deriveChild(2).deriveChild(0);

    // Build the wallet receiving address (payment + stake key hashes) and
    // the rewards (stake) address.
    const auto base_addr = cardano::BaseAddress::fromKeys(
        cardano::NetworkID::mainnet,
        payment_xsk.publicKey(),
        stake_xsk.publicKey()
    );
    const auto rewards_addr = cardano::RewardsAddress::fromKey(
        cardano::NetworkID::mainnet, stake_xsk.publicKey()
    );

    std::cout << "Address: " << base_addr.toBech32() << std::endl;
    std::cout << "Rewards: " << rewards_addr.toBech32() << std::endl;

    // Because the chain code supports non-hardened public derivation, fresh
    // receiving addresses can be generated from the account public key alone
    // (no private key material required) - this is how watch-only wallets
    // work.
    const auto account_xvk = account_xsk.publicKey();
    const auto payment_xvk_1 = account_xvk.deriveChild(0).deriveChild(1);
    const auto stake_xvk = account_xvk.deriveChild(2).deriveChild(0);
    const auto next_addr = cardano::BaseAddress::fromKeys(
        cardano::NetworkID::mainnet, payment_xvk_1, stake_xvk
    );
    std::cout << "Next:    " << next_addr.toBech32() << std::endl;

    return 0;
}
