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
 * port/ti/am26xx/autosar/test/host/crypto_test_list.c
 *
 * The test table, shared by the host binary and the board demo.
 * Order matters: test_uninit_rejected needs the driver before its first
 * Crypto_Init, test_init_without_client leaves it uninitialised.
 */

#include "crypto_test.h"

const ct_case ct_cases[] = {
    {"test_uninit_rejected", test_uninit_rejected},
    {"test_init_without_client", test_init_without_client},
    {"test_version_info", test_version_info},
    {"test_version_null", test_version_null},
    {"test_rng_singlecall", test_rng_singlecall},
    {"test_update_from_idle", test_update_from_idle},
    {"test_bad_object", test_bad_object},
    {"test_unsupported_service", test_unsupported_service},
    {"test_null_output_len", test_null_output_len},
    {"test_zero_output_len", test_zero_output_len},
    {"test_async_rejected", test_async_rejected},
    {"test_cancel_unknown", test_cancel_unknown},
    {"test_set_get_ram_iv", test_set_get_ram_iv},
    {"test_key_invalid_after_set", test_key_invalid_after_set},
    {"test_get_denied_element", test_get_denied_element},
    {"test_get_exportable", test_get_exportable},
    {"test_get_not_available", test_get_not_available},
    {"test_wrapped_roundtrip", test_wrapped_roundtrip},
    {"test_size_mismatch", test_size_mismatch},
    {"test_write_denied", test_write_denied},
    {"test_init_value", test_init_value},
    {"test_ids_get", test_ids_get},
    {"test_copy_denied", test_copy_denied},
    {"test_copy_allowed", test_copy_allowed},
    {"test_key_dets", test_key_dets},
#ifndef WH_AM26XX_AUTOSAR_DEMO
    {"test_persist_restore", test_persist_restore},
#endif
    {"test_sha256_abc", test_sha256_abc},
    {"test_hash_stream_1byte", test_hash_stream_1byte},
    {"test_hash_truncate", test_hash_truncate},
    {"test_hash_small_buffer", test_hash_small_buffer},
    {"test_sha384_sha512_sha224_kat", test_sha384_sha512_sha224_kat},
    {"test_cmac_rfc4493_ex2", test_cmac_rfc4493_ex2},
    {"test_hmac_rfc4231_tc1", test_hmac_rfc4231_tc1},
    {"test_hmac_oversize", test_hmac_oversize},
    {"test_mac_verify", test_mac_verify},
    {"test_cancel_streaming_hash", test_cancel_streaming_hash},
    {"test_busy_object", test_busy_object},
    {"test_aes_ecb_fips197", test_aes_ecb_fips197},
    {"test_cbc_roundtrip", test_cbc_roundtrip},
    {"test_cbc_stream_odd_chunks", test_cbc_stream_odd_chunks},
    {"test_ctr_stream", test_ctr_stream},
    {"test_gcm_nist_tc2", test_gcm_nist_tc2},
    {"test_gcm_tamper", test_gcm_tamper},
    {"test_cipher_key_not_valid", test_cipher_key_not_valid},
    {"test_cipher_null_pointer", test_cipher_null_pointer},
    {"test_cipher_wrapped_key", test_cipher_wrapped_key},
    {"test_ecdsa_roundtrip", test_ecdsa_roundtrip},
    {"test_ecdsa_verify_external_le_key", test_ecdsa_verify_external_le_key},
    {"test_sig_len", test_sig_len},
    {"test_counter_read_increment", test_counter_read_increment},
    {"test_counter_overflow", test_counter_overflow},
    {"test_keygen_sym", test_keygen_sym},
    {"test_keygen_ecc_sign_verify", test_keygen_ecc_sign_verify},
    {"test_ecdh_p256_agree", test_ecdh_p256_agree},
    {"test_x25519_agree", test_x25519_agree},
    {"test_hkdf_rfc5869_tc3", test_hkdf_rfc5869_tc3},
    {"test_cmac_kdf", test_cmac_kdf},
    {"test_derive_pbkdf_unsupported", test_derive_pbkdf_unsupported},
    {"test_random_seed_she", test_random_seed_she},
    {"test_cert_unsupported", test_cert_unsupported},
    {"test_keymgmt_dets", test_keymgmt_dets},
    {"test_she_load_key_proof", test_she_load_key_proof},
    {"test_she_cmac", test_she_cmac},
    {"test_she_ecb", test_she_ecb},
};

const unsigned ct_num_cases = (unsigned)(sizeof(ct_cases) / sizeof(ct_cases[0]));
