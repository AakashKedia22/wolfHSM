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
 * port/ti/am26xx/config/user_settings_common.h
 *
 * wolfCrypt algorithms and platform options shared by the wolfHSM server
 * (HSM, tifs/user_settings.h) and its clients (R5F, mcu/user_settings.h).
 * Both sides must agree: the client offloads, and the wolfHSM tests run,
 * exactly the algorithms enabled here.
 */

#ifndef PORT_TI_AM26XX_USER_SETTINGS_COMMON_H_
#define PORT_TI_AM26XX_USER_SETTINGS_COMMON_H_

/* Platform */
#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define SIZEOF_LONG_LONG 8
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define WOLFSSL_USE_ALIGN
#define WOLFSSL_SMALL_STACK /* big temporaries on the heap, not the stack */
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_DEV_RANDOM
#define NO_WOLFSSL_DIR
#define WOLFSSL_NO_SOCK
#define WOLFSSL_IGNORE_FILE_WARN
#define NO_ERROR_STRINGS
#define NO_ERROR_QUEUE
#define NO_MAIN_DRIVER
#define WOLFSSL_USER_CURRTIME
#define USER_TICKS
#define NO_ASN_TIME
#define XSTRCASECMP(s1, s2) strcmp((s1), (s2)) /* no strings.h in TI libc */

/* Required by wolfHSM */
#define WOLF_CRYPTO_CB
#define WOLF_CRYPTO_CB_KEYSTORE /* port keys: WC_ALGO_TYPE_KEYSTORE requests */
#define WOLF_PRIVATE_KEY_ID     /* port keys: key references in wolfCrypt keys */
#define WOLFSSL_KEY_GEN
#define WOLFSSL_ASN_TEMPLATE
#define HAVE_ANONYMOUS_INLINE_AGGREGATES 1
#define WC_NO_DEFAULT_DEVID
#define NO_OLD_RNGNAME
#define NO_OLD_WC_NAMES
#define NO_OLD_SHA_NAMES
#define NO_OLD_MD5_NAME
#define HAVE_HASHDRBG

/* Math: generic sp_int, small code, sized for ECC P-256 (RSA-2048 with
 * WH_AM26XX_RSA) */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_SP_SMALL
#define SP_WORD_SIZE 32
#ifdef WH_AM26XX_RSA
#define SP_INT_BITS 2048
#else
#define SP_INT_BITS 256
#endif

/* ECC P-256 */
#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define ECC_USER_CURVES /* P-256 only */
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE

/* Curve25519 (X25519), small code. No Ed25519: does not fit in HSM RAM */
#define HAVE_CURVE25519
#define CURVE25519_SMALL

/* RSA, optional (WH_RSA=yes on BOTH the HSM and the client build sets
 * WH_AM26XX_RSA): up to 2048 bits, modular exponentiation on the PKA
 * (tifs/user_settings.h); padding, ASN.1 and key generation are rsa.c. Off by
 * default: key generation stays in software on the HSM M4 (TIFS has no PKA
 * key generation), a minute or more per 2048-bit key inside the HSM server
 * interrupt. Not RSA_LOW_MEM: the PKA private operation needs the CRT
 * parameters. */
#ifdef WH_AM26XX_RSA
#define WC_RSA_BLINDING
#define WOLFSSL_KEY_TO_DER /* wc_RsaKeyToPublicDer() for wolfHSM key export */
#else
#define NO_RSA
#endif

/* AES, CMAC */
#define HAVE_AES_CBC
#define HAVE_AESGCM
#define GCM_SMALL
#define WOLFSSL_AES_COUNTER
#define WOLFSSL_AES_DIRECT
#define HAVE_AES_ECB
#define WOLFSSL_CMAC
#define WOLFSSL_AES_SMALL_TABLES

/* Hash, HMAC, KDF */
#define WOLFSSL_SHA224
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define USE_SLOW_SHA512 /* ~6KB smaller */
#define HAVE_HKDF
#define HAVE_CMAC_KDF

/* Off */
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_SHA
#define NO_DES3
#define NO_PWDBASED
#define NO_SIG_WRAPPER
/* NO_CERTS also hides asn.c's key encoders (wc_RsaKeyToPublicDer, used by
 * wolfHSM for RSA), so only without RSA */
#ifndef WH_AM26XX_RSA
#define NO_CERTS
#endif
#define WOLFSSL_NO_PEM
#define NO_SESSION_CACHE
#define NO_PSK
#define NO_TLS
#define WOLFSSL_NO_TLS12
#define WOLFSSL_USER_IO

#endif /* !PORT_TI_AM26XX_USER_SETTINGS_COMMON_H_ */
