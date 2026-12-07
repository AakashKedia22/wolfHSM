/* Test shadow of wolfBoot include/hal.h: only what src/dice/dice.c needs */
#ifndef SHADOW_HAL_H
#define SHADOW_HAL_H
#include <stddef.h>
#include <stdint.h>
int hal_uds_derive_key(uint8_t *out, size_t out_len);
int hal_attestation_get_lifecycle(uint32_t *lifecycle);
int hal_attestation_get_implementation_id(uint8_t *buf, size_t *len);
int hal_attestation_get_ueid(uint8_t *buf, size_t *len);
int hal_attestation_get_iak_private_key(uint8_t *buf, size_t *len);
#endif
