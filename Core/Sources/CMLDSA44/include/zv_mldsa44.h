#pragma once
#include <stddef.h>
#include <stdint.h>

void zv_mldsa44_public(const uint8_t seed[32], uint8_t public_key[1312]);
int zv_mldsa44_sign(const uint8_t seed[32], const uint8_t *message, size_t length,
                    const uint8_t *context, size_t context_length, uint8_t signature[2420]);
