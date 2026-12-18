#!/bin/sh
# Exercise the C adapter and the carry boundaries used during derivation.
set -eu
cd "$(dirname "$0")/../Core/Sources/CWallet"
work=$(mktemp -d "${TMPDIR:-/tmp}/zv-wallet.XXXXXXXX")
trap 'rm -f "$work/check" "$work/addresses" && rm -rf "$work/check.dSYM" && rmdir "$work"' EXIT
xcrun clang -Werror=shorten-64-to-32 -O1 -g -fsanitize=address,undefined,implicit-integer-truncation -fno-sanitize-recover=all \
    -Iinclude -Iupstream -DUSE_ETHEREUM=1 -DUSE_BIP32_CACHE=0 \
    -Dblake2b=zv_wallet_blake2b -Dblake2b_init_param=zv_wallet_blake2b_init_param \
    wallet_addresses.c upstream/*.c upstream/*/*.c -o "$work/check" -x c - <<'EOF'
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "address.h"
#include "base58.h"
#include "bignum.h"
#include "bip32.h"
#include "rand.h"
#include "wallet_addresses.h"

// The upstream multiplication helper is internal to bignum.c.
extern void bn_multiply_long(const bignum256 *, const bignum256 *, bignum512 *);

static void check_carries(void) {
    bignum256 max;
    for (int i = 0; i < BN_LIMBS; i++) max.val[i] = BN_LIMB_MASK;
    bignum512 product = {0};
    bn_multiply_long(&max, &max, &product);
    // With B = 2^29 and n limbs, (B^n - 1)^2 = B^(2n) - 2B^n + 1.
    assert(product.val[0] == 1);
    for (int i = 1; i < BN_LIMBS; i++) assert(product.val[i] == 0);
    assert(product.val[BN_LIMBS] == BN_LIMB_MASK - 1);
    for (int i = BN_LIMBS + 1; i < 2 * BN_LIMBS; i++) assert(product.val[i] == BN_LIMB_MASK);
    // x = modulus forces the maximum multiplier B - 1 and the top carry B - 1.
    bignum256 x = max;
    bn_divide_base(&x, &max);
    assert(!memcmp(x.val, max.val, sizeof(x.val)));
}

static void check_lengths(void) {
    char formatted[sizeof("184467440737095516150x")];
    assert(bn_format_uint64(UINT64_MAX, NULL, "0x", 0, 0, false, 0,
                            formatted, sizeof(formatted)) == sizeof(formatted) - 1);
    assert(!strcmp(formatted, "184467440737095516150x"));
    assert(bn_format_uint64(42, "$", "", 0, 0, false, 0, formatted, 4) == 3);
    assert(!strcmp(formatted, "$42"));
    for (size_t size = 0; size < 4; size++) {
        memset(formatted, 'x', sizeof(formatted));
        assert(!bn_format_uint64(42, "$", NULL, 0, 0, false, 0, formatted, size));
        for (size_t i = 0; i < size; i++) assert(!formatted[i]);
        assert(formatted[size] == 'x');
    }
    uint8_t raw[128] = {0}, decoded[128] = {0};
    char text[192];
    memset(raw + 1, 0xff, sizeof(raw) - 1);
    assert(!base58_encode_check(raw, -1, HASHER_SHA2D, text, sizeof(text)));
    assert(!base58_encode_check(raw, 1, HASHER_SHA2D, text, -1));
    assert(!base58_decode_check("", HASHER_SHA2D, decoded, -1));
    assert(base58_encode_check(raw, sizeof(raw), HASHER_SHA2D, text, sizeof(text)));
    assert(base58_decode_check(text, HASHER_SHA2D, decoded, sizeof(decoded)) == sizeof(raw));
    assert(!memcmp(raw, decoded, sizeof(raw)));
    assert(address_prefix_bytes_len(UINT32_MAX) == 4);
    HDNode node = {0};
    assert(!hdnode_from_seed(raw, -1, "secp256k1", &node));
    random_permute(text, 0);
    random_permute(text, SIZE_MAX);
}

int main(void) {
    check_lengths();
    check_carries();
    uint8_t seed[64];
    ZVWalletAddresses first, retry, empty = {0};
    for (int n = 0; n < 256; n++) {
        for (int j = 0; j < 64; j++) seed[j] = (uint8_t)(n + j * (n % 7));
        assert(zv_wallet_addresses(seed, sizeof(seed), &first));
        assert(zv_wallet_addresses(seed, sizeof(seed), &retry));
        assert(!memcmp(&first, &retry, sizeof(first)));
        assert(strlen(first.eth) == 42 && strlen(first.btc) == 42);
        assert(strlen(first.sol) >= 32 && strlen(first.sol) <= 44);
        printf("%s %s %s\n", first.eth, first.sol, first.btc);
        assert(!zv_wallet_addresses(seed, sizeof(seed) - 1, &retry));
        assert(!memcmp(&retry, &empty, sizeof(empty)));
    }
    assert(!zv_wallet_addresses(seed, SIZE_MAX, &first));
    assert(!memcmp(&first, &empty, sizeof(first)));
    assert(!zv_wallet_addresses(NULL, sizeof(seed), &first));
    assert(!zv_wallet_addresses(seed, sizeof(seed), NULL));
}
EOF
"$work/check" > "$work/addresses"
# Address output of the pinned upstream sources, before local byte-width edits.
expected=83f03132a97b5456a3e281ba040372c0965c79144adef6aebb585f7814c15aef
actual=$(shasum -a 256 < "$work/addresses")
if [ "${actual%% *}" != "$expected" ]; then
    echo "Wallet addresses differ from the upstream reference" >&2
    exit 1
fi
echo "PASS wallet ASan, UBSan, integer truncation and 768 address comparisons"
