#ifndef ZV_WALLET_ADDRESSES_H
#define ZV_WALLET_ADDRESSES_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>

typedef struct {
    char eth[43];
    char sol[45];
    char btc[91];
} ZVWalletAddresses;

bool zv_wallet_addresses(const uint8_t *seed, size_t seed_len, ZVWalletAddresses *output);

#endif
