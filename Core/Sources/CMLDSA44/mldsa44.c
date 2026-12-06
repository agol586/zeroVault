#include "zv_mldsa44.h"
#include <stdbool.h>
#include <stdlib.h>
#include <arpa/inet.h>
#define htobe32(x) htonl(x)
#include <string.h>
#define fatal_f(...) abort()
#if !__has_include(<openssh-10.6p1/libcrux_internal.h>)
#error "Run scripts/prepare-libcrux.sh before building ZeroVault."
#endif
#include <openssh-10.6p1/libcrux_internal.h>

static libcrux_mldsa44_keypair expand(const uint8_t seed[32]) {
    libcrux_mldsa44_keypair_rnd input;
    memcpy(input.data, seed, sizeof(input.data));
    libcrux_mldsa44_keypair pair = libcrux_ml_dsa_ml_dsa_44_portable_generate_key_pair(input);
    memset_s(&input, sizeof(input), 0, sizeof(input));
    return pair;
}

void zv_mldsa44_public(const uint8_t seed[32], uint8_t public_key[1312]) {
    libcrux_mldsa44_keypair pair = expand(seed);
    memcpy(public_key, pair.verification_key.data, sizeof(pair.verification_key.data));
    memset_s(&pair, sizeof(pair), 0, sizeof(pair));
}

int zv_mldsa44_sign(const uint8_t seed[32], const uint8_t *message, size_t length,
                    const uint8_t *context, size_t context_length, uint8_t signature[2420]) {
    libcrux_mldsa44_keypair pair = expand(seed);
    libcrux_mldsa44_sign_rnd random;
    arc4random_buf(random.data, sizeof(random.data));
    libcrux_mldsa44_sign_result result = libcrux_ml_dsa_ml_dsa_44_portable_sign(
        &pair.signing_key, (libcrux_mldsa44_message){message, length},
        (libcrux_mldsa44_message){context, context_length}, random);
    int ok = result.tag == LIBCRUX_RESULT_OK;
    if (ok) memcpy(signature, result.val.case_Ok.data, sizeof(result.val.case_Ok.data));
    memset_s(&pair, sizeof(pair), 0, sizeof(pair));
    memset_s(&random, sizeof(random), 0, sizeof(random));
    memset_s(&result, sizeof(result), 0, sizeof(result));
    return ok;
}
