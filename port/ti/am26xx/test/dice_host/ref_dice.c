/*
 * Reference token builder for the DICE host test: the unmodified wolfBoot
 * src/dice/dice.c (pin 957ebf44, software mode, WOLFBOOT_HASH_SHA256) with its
 * wolfBoot dependencies stubbed (shadow/ headers, the functions below).
 * WOLFBOOT_SRC points at the wolfBoot tree.
 */
#include <stdint.h>
#include <string.h>

#define WOLFBOOT_HASH_SHA256
/* "wolfBoot" the reference measures: g_ref_fw, g_ref_fw_len bytes */
extern uint8_t g_ref_fw[];
extern size_t  g_ref_fw_len;
#define ARCH_FLASH_OFFSET ((uintptr_t)g_ref_fw)
#define WOLFBOOT_PARTITION_BOOT_ADDRESS ((uintptr_t)g_ref_fw + g_ref_fw_len)

#include WOLFBOOT_DICE_C

/* inputs for the stubs, set by the test */
uint8_t g_ref_uds[32];
uint8_t g_ref_impl[32];
uint32_t g_ref_lifecycle;
uint8_t g_ref_app_hash[32];
uint8_t g_ref_signer[32];

int hal_uds_derive_key(uint8_t *out, size_t out_len)
{
    if (out_len != 32) return -1;
    memcpy(out, g_ref_uds, 32);
    return 0;
}
int hal_attestation_get_lifecycle(uint32_t *lifecycle)
{
    *lifecycle = g_ref_lifecycle;
    return 0;
}
int hal_attestation_get_implementation_id(uint8_t *buf, size_t *len)
{
    memcpy(buf, g_ref_impl, 32);
    *len = 32;
    return 0;
}
int hal_attestation_get_ueid(uint8_t *buf, size_t *len)
{
    (void)buf; (void)len;
    return -1; /* dice.c derives it from the UDS */
}
int hal_attestation_get_iak_private_key(uint8_t *buf, size_t *len)
{
    (void)buf; (void)len;
    return -1;
}
int wolfBoot_open_image(struct wolfBoot_image *img, uint8_t part)
{
    (void)img; (void)part;
    return 0;
}
uint16_t wolfBoot_get_header(struct wolfBoot_image *img, uint16_t type,
                             uint8_t **ptr)
{
    (void)img;
    if (type == HDR_HASH) { *ptr = g_ref_app_hash; return 32; }
    if (type == HDR_PUBKEY) { *ptr = g_ref_signer; return 32; }
    return 0;
}
