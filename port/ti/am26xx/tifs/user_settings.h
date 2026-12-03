/*
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfHSM.
 *
 * wolfHSM is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfHSM is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with wolfHSM.  If not, see <http://www.gnu.org/licenses/>.
 */
/*
 * port/ti/am26xx/tifs/user_settings.h
 *
 * wolfCrypt configuration of the wolfHSM server inside the TIFS HSM runtime
 * (Cortex-M4). Hardware AES/ECC/TRNG through the wolfSSL TI AM26xx port
 * (WH_AM26XX_HW_CRYPTO) or all software; heap in the OCRAM extension RAM.
 */

#ifndef USER_SETTINGS_H
#define USER_SETTINGS_H

#include "user_settings_common.h"

#ifdef WH_AM26XX_HW_CRYPTO
/* Hardware crypto through the wolfSSL TI AM26xx port
 * (wolfcrypt/src/port/ti-am26xx, set by wolfhsm_hsmrt.mak):
 *   WOLFSSL_TI_CRYPT  AES (ECB/CBC/CTR/GCM/direct) on the DTHE, in place of
 *                     aes.c. CMAC stays cmac.c over the DTHE block cipher.
 *   WOLFSSL_TI_ECC    ECDSA/ECDH/keygen/key check on the PKA, as crypto
 *                     callback device WOLFSSL_TI_PKA_DEV_ID (the wolfHSM
 *                     server devId). WOLF_CRYPTO_CB_ONLY_ECC drops the
 *                     software ECC math (~15KB): every ECC operation must be
 *                     handled by the port.
 *   WOLFSSL_TI_RSA    (WH_AM26XX_RSA only) RSA public/private modular
 *                     exponentiation on the PKA,
 *                     with software blinding around the private operation
 *                     (WOLFSSL_TI_RSA_BLINDING, TIFS has none). Padding,
 *                     ASN.1 and key generation stay in rsa.c.
 *   WOLFSSL_TI_RNG    Hash_DRBG seeded from the TRNG.
 * SHA-2/HMAC stay in software: WOLFSSL_TI_HASH replaces wc_Sha256 & co. with
 * a different structure, and the wolfHSM server restores hash state into the
 * software structure (digest, loLen, hiLen) between requests.
 * The HSM runtime opens DTHE, TRNG and PKA instance 0 in main_nortos.c, so
 * the port uses those handles (WOLFSSL_TI_EXTERN_HANDLES). TIFS services and
 * wolfHSM requests both run from the HSM server interrupt, one at a time. */
#define WOLFSSL_TI_CRYPT
#define WOLFSSL_TI_ECC
#define WOLF_CRYPTO_CB_ONLY_ECC
#ifdef WH_AM26XX_RSA
#define WOLFSSL_TI_RSA
#define WOLFSSL_TI_RSA_BLINDING
#endif
#define WOLFSSL_TI_RNG
#define WOLFSSL_TI_EXTERN_HANDLES
extern int wolfSSL_TI_GenerateSeed(unsigned char* output, unsigned int sz);
#define CUSTOM_RAND_GENERATE_SEED wolfSSL_TI_GenerateSeed
#else
/* RNG seed: TRNG via the TIFS RNG module (tifs/wh_am26xx_hsmrt.c) */
extern int wh_Am26xx_GenerateSeed(unsigned char* output, unsigned int sz);
#define CUSTOM_RAND_GENERATE_SEED wh_Am26xx_GenerateSeed
#endif

/* Heap: wolfCrypt's own allocator in the extension RAM (tifs/wh_am26xx_heap.c)
 * instead of the small HSMRt malloc heap */
#define XMALLOC_USER

#endif /* USER_SETTINGS_H */
