/* Test shadow of wolfBoot include/image.h: only what src/dice/dice.c needs */
#ifndef SHADOW_IMAGE_H
#define SHADOW_IMAGE_H
#include <stddef.h>
#include <stdint.h>
#define NOINLINEFUNCTION __attribute__((noinline))
#define WOLFBOOT_SHA_DIGEST_SIZE 32
#define WOLFBOOT_SHA_BLOCK_SIZE 256
#define PART_BOOT 0
#define HDR_HASH 3
#define HDR_PUBKEY 16
struct wolfBoot_image { int dummy; };
int wolfBoot_open_image(struct wolfBoot_image *img, uint8_t part);
uint16_t wolfBoot_get_header(struct wolfBoot_image *img, uint16_t type,
                             uint8_t **ptr);
#endif
