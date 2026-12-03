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
 * port/ti/am26xx/autosar/test/host/user_settings.h
 *
 * Host wolfCrypt configuration with the same algorithm set as the HSM image
 * (port/ti/am26xx/config/user_settings_common.h: P-256 only, NO_RSA, no
 * Ed25519/SHA-1/SHA-3, NO_CERTS), so host test coverage equals board
 * coverage. Platform options differ (64-bit host, software only).
 */

#ifndef AUTOSAR_HOST_USER_SETTINGS_H_
#define AUTOSAR_HOST_USER_SETTINGS_H_

/* Platform */
/* The host keeps its filesystem: wolfCrypt seeds from /dev/urandom */
#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_WRITEV
#define NO_WOLFSSL_DIR
#define WOLFSSL_NO_SOCK
#define WOLFSSL_IGNORE_FILE_WARN
#define NO_ERROR_STRINGS
#define NO_ERROR_QUEUE
#define NO_MAIN_DRIVER
#define NO_ASN_TIME
#define XSTRCASECMP(s1, s2) strcmp((s1), (s2))

/* Required by wolfHSM */
#define WOLF_CRYPTO_CB
#define WOLF_CRYPTO_CB_KEYSTORE
#define WOLF_PRIVATE_KEY_ID
#define WOLFSSL_KEY_GEN
#define WOLFSSL_ASN_TEMPLATE
#define HAVE_ANONYMOUS_INLINE_AGGREGATES 1
#define WC_NO_DEFAULT_DEVID
#define NO_OLD_RNGNAME
#define NO_OLD_WC_NAMES
#define NO_OLD_SHA_NAMES
#define NO_OLD_MD5_NAME
#define HAVE_HASHDRBG

/* Math */
#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_SP_SMALL
#define SP_INT_BITS 256

/* ECC P-256 */
#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define ECC_USER_CURVES
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_DHE

/* X25519 only */
#define HAVE_CURVE25519
#define CURVE25519_SMALL

#define NO_RSA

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
#define NO_CERTS
#define WOLFSSL_NO_PEM
#define NO_SESSION_CACHE
#define NO_PSK
#define NO_TLS
#define WOLFSSL_NO_TLS12
#define WOLFSSL_USER_IO

#endif /* !AUTOSAR_HOST_USER_SETTINGS_H_ */
