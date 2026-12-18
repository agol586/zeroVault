#include "wallet_addresses.h"
#include <stdlib.h>
#include "upstream/address.h"
#include "upstream/base58.h"
#include "upstream/bip32.h"
#include "upstream/memzero.h"
#include "upstream/rand.h"
#include "upstream/segwit_addr.h"

#define HARDENED 0x80000000u

// Trezor uses the system CSPRNG for blinding curve operations.
void random_buffer(uint8_t *buffer, size_t length) {
    arc4random_buf(buffer, length);
}

static bool derive(HDNode *node, const uint8_t seed[64], const char *curve,
                   const uint32_t *path, size_t depth) {
    if (!hdnode_from_seed(seed, 64, curve, node)) {
        return false;
    }
    for (size_t i = 0; i < depth; i++) {
        if (!hdnode_private_ckd(node, path[i])) {
            return false;
        }
    }
    return true;
}

bool zv_wallet_addresses(const uint8_t *seed, size_t seed_len, ZVWalletAddresses *output) {
    if (!output) {
        return false;
    }
    memzero(output, sizeof(*output));
    if (!seed || seed_len != 64) {
        return false;
    }
    static const uint32_t eth_path[] = {44 | HARDENED, 60 | HARDENED, HARDENED, 0, 0};
    static const uint32_t sol_path[] = {44 | HARDENED, 501 | HARDENED, HARDENED, HARDENED};
    static const uint32_t btc_path[] = {84 | HARDENED, HARDENED, HARDENED, 0, 0};
    HDNode node = {0};
    uint8_t hash[20] = {0};
    size_t sol_size = sizeof(output->sol);
    bool success = false;

    if (!derive(&node, seed, "secp256k1", eth_path, 5) ||
        !hdnode_get_ethereum_pubkeyhash(&node, hash)) {
        goto done;
    }
    ethereum_address_checksum(hash, output->eth, false, 0);

    if (!derive(&node, seed, "ed25519", sol_path, 4) ||
        hdnode_fill_public_key(&node) != 0 ||
        !b58enc(output->sol, &sol_size, node.public_key + 1, 32)) {
        goto done;
    }

    if (!derive(&node, seed, "secp256k1", btc_path, 5) ||
        hdnode_fill_public_key(&node) != 0) {
        goto done;
    }
    ecdsa_get_pubkeyhash(node.public_key, HASHER_SHA2_RIPEMD, hash);
    success = segwit_addr_encode(output->btc, "bc", 0, hash, sizeof(hash)) == 1;

done:
    memzero(&node, sizeof(node));
    if (!success) {
        memzero(output, sizeof(*output));
    }
    return success;
}
