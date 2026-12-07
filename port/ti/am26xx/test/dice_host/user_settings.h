/*
 * port/ti/am26xx/test/dice_host/user_settings.h
 *
 * Host wolfCrypt configuration for the DICE host test: the HSM algorithm set
 * (P-256, SHA-256, HKDF), software only, plus deterministic-k ECDSA and the
 * WOLFSSL_PUBLIC_MP the reference wolfBoot dice.c uses.
 */
#ifndef DICE_HOST_USER_SETTINGS_H_
#define DICE_HOST_USER_SETTINGS_H_

#define WOLFCRYPT_ONLY
#define SINGLE_THREADED
#define NO_WRITEV
#define NO_WOLFSSL_DIR
#define WOLFSSL_NO_SOCK
#define WOLFSSL_IGNORE_FILE_WARN
#define NO_ERROR_STRINGS
#define NO_MAIN_DRIVER
#define NO_ASN_TIME
#define WOLF_CRYPTO_CB
#define WOLFSSL_ASN_TEMPLATE
#define HAVE_ANONYMOUS_INLINE_AGGREGATES 1
#define NO_OLD_RNGNAME
#define NO_OLD_MD5_NAME
#define HAVE_HASHDRBG

#define WOLFSSL_SP_MATH_ALL
#define WOLFSSL_SP_SMALL
#define SP_INT_BITS 512
#define WOLFSSL_PUBLIC_MP

#define HAVE_ECC
#define ECC_TIMING_RESISTANT
#define ECC_USER_CURVES
#define HAVE_ECC_SIGN
#define HAVE_ECC_VERIFY
#define HAVE_ECC_KEY_EXPORT
#define HAVE_ECC_KEY_IMPORT
#define WOLFSSL_ECDSA_DETERMINISTIC_K
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_RC4
#define NO_MD4
#define NO_MD5
#define NO_SHA
#define NO_PWDBASED
#define NO_AES
#define NO_CERTS
#define WOLFSSL_SHA224
#define WOLFSSL_SHA384
#define WOLFSSL_SHA512
#define HAVE_HKDF

#endif
