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
 * port/ti/am26xx/autosar/test/host/test_key.c
 *
 * Key element store tests (SWS_Crypto_00039, 00075..00093, 00139, 00140,
 * 00146, 00148, 00155, 00160, 00196, 00197 and the key element placement
 * rule of the plan).
 */

#include "crypto_test.h"
#include "Crypto_Int.h"
#include "Crypto_Wh.h"

#include "wolfhsm/wh_error.h"
#include "wolfhsm/wh_client.h"
#include "wolfhsm/wh_keyid.h"
#include "port/ti/am26xx/wh_am26xx_svc.h"

static void fillSeq(uint8* b, uint32 n)
{
    uint32 i;
    for (i = 0; i < n; i++) {
        b[i] = (uint8)i;
    }
}

void test_set_get_ram_iv(void)
{
    uint8  iv[16];
    uint8  out[16];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    fillSeq(iv, sizeof(iv));
    memset(out, 0, sizeof(out));
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_IV, iv, sizeof(iv)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(0u, CRYPTO_KE_CIPHER_IV, out, &outLen),
                 E_OK);
    CT_ASSERT_EQ(outLen, 16);
    CT_ASSERT_MEM(out, iv, sizeof(iv));
}

void test_key_invalid_after_set(void)
{
    uint8 k[16];

    ct_DriverInit();
    fillSeq(k, sizeof(k));
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_Key_Check(0u), CRYPTO_E_KEY_NOT_VALID);
    CT_ASSERT_EQ(Crypto_KeySetValid(0u), E_OK);
    CT_ASSERT_EQ(Crypto_Key_Check(0u), E_OK);
    /* a further set makes it invalid again */
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_Key_Check(0u), CRYPTO_E_KEY_NOT_VALID);
}

void test_get_denied_element(void)
{
    uint8  k[16];
    uint8  out[16];
    uint8  ref[16];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    fillSeq(k, sizeof(k));
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 E_OK);
    memset(out, 0xEE, sizeof(out));
    memset(ref, 0xEE, sizeof(ref));
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyElementGet(0u, CRYPTO_KE_CIPHER_KEY, out, &outLen),
                 CRYPTO_E_KEY_READ_FAIL);
    CT_ASSERT_MEM(out, ref, sizeof(out));
    CT_ASSERT_EQ(Det_LastRuntimeErrorId, CRYPTO_E_RE_KEY_READ_FAIL);
}

void test_get_exportable(void)
{
    uint8  k[16];
    uint8  out[16];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    fillSeq(k, sizeof(k));
    memset(out, 0, sizeof(out));
    CT_ASSERT_EQ(Crypto_KeyElementSet(1u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(1u, CRYPTO_KE_CIPHER_KEY, out, &outLen),
                 E_OK);
    CT_ASSERT_EQ(outLen, 16);
    CT_ASSERT_MEM(out, k, sizeof(k));
}

void test_get_not_available(void)
{
    uint8  out[64];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    Det_TestReset();
    /* key 4 element 1 has never been written */
    CT_ASSERT_EQ(Crypto_KeyElementGet(4u, 1u, out, &outLen),
                 CRYPTO_E_KEY_NOT_AVAILABLE);
    CT_ASSERT_EQ(Det_LastRuntimeErrorId, CRYPTO_E_RE_KEY_NOT_AVAILABLE);
}

void test_wrapped_roundtrip(void)
{
    whClientContext* c = ct_Client();
    uint8            plain[16];
    uint8            blob[256];
    uint16_t         blobSz = sizeof(blob);
    uint8            got[256];
    uint32           gotLen = sizeof(got);
    whNvmMetadata    meta;

    ct_DriverInit();
    fillSeq(plain, sizeof(plain));
    memset(&meta, 0, sizeof(meta));
    /* the wrapped key must name the element's wolfHSM key ID */
    meta.id = WH_CLIENT_KEYID_MAKE_WRAPPED_META(c->comm->client_id,
                                                Crypto_Wh_KeyId(2u, 0u));
    meta.len   = sizeof(plain);
    meta.flags = WH_NVM_FLAGS_USAGE_ANY;
    CT_ASSERT_EQ(wh_Client_KeyWrap(
                     c, WC_CIPHER_AES_GCM,
                     WH_CLIENT_KEYID_MAKE_PORT(WH_AM26XX_PORTKEY_DEVWRAP),
                     plain, sizeof(plain), &meta, blob, &blobSz),
                 WH_ERROR_OK);

    CT_ASSERT_EQ(Crypto_KeyElementSet(2u, CRYPTO_KE_CIPHER_KEY, blob, blobSz),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementGet(2u, CRYPTO_KE_CIPHER_KEY, got, &gotLen),
                 E_OK);
    CT_ASSERT(gotLen > sizeof(plain));
    CT_ASSERT(memcmp(got, plain, sizeof(plain)) != 0);
    /* the exported blob is accepted again */
    CT_ASSERT_EQ(Crypto_KeyElementSet(2u, CRYPTO_KE_CIPHER_KEY, got, gotLen),
                 E_OK);
}

void test_size_mismatch(void)
{
    uint8 k[15];

    ct_DriverInit();
    memset(k, 0x11, sizeof(k));
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 CRYPTO_E_KEY_SIZE_MISMATCH);
}

void test_write_denied(void)
{
    uint8 v = 0x01;

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_KeyElementSet(5u, CRYPTO_KE_KEYEXCHANGE_ALGORITHM, &v, 1u),
                 CRYPTO_E_KEY_WRITE_FAIL);
}

void test_init_value(void)
{
    uint8  out[4];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_KeyElementGet(6u, CRYPTO_KE_KEYDERIVATION_ALGORITHM,
                                      out, &outLen),
                 E_OK);
    CT_ASSERT_EQ(outLen, 1);
    CT_ASSERT_EQ(out[0], 0x01);
}

void test_ids_get(void)
{
    uint32 ids[8];
    uint32 n = 8;
    uint32 small[2];
    uint32 ns = 2;

    ct_DriverInit();
    CT_ASSERT_EQ(Crypto_KeyElementIdsGet(6u, ids, &n), E_OK);
    CT_ASSERT_EQ(n, 4);
    CT_ASSERT_EQ(ids[0], 1);
    CT_ASSERT_EQ(ids[1], 13);
    CT_ASSERT_EQ(ids[2], 14);
    CT_ASSERT_EQ(ids[3], 15);
    CT_ASSERT_EQ(Crypto_KeyElementIdsGet(6u, small, &ns), CRYPTO_E_SMALL_BUFFER);
}

void test_copy_denied(void)
{
    uint8 k[16];

    ct_DriverInit();
    fillSeq(k, sizeof(k));
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeyElementCopy(0u, CRYPTO_KE_CIPHER_KEY, 1u,
                                       CRYPTO_KE_CIPHER_KEY),
                 CRYPTO_E_KEY_READ_FAIL);
}

void test_copy_allowed(void)
{
    uint8  k[16];
    uint8  out[16];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    fillSeq(k, sizeof(k));
    CT_ASSERT_EQ(Crypto_KeyElementSet(1u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 E_OK);
    /* key 1 (readable) into key 0 (writable): a secret never read by the
     * caller reaches an HSM element */
    CT_ASSERT_EQ(Crypto_KeyElementCopy(1u, CRYPTO_KE_CIPHER_KEY, 0u,
                                       CRYPTO_KE_CIPHER_KEY),
                 E_OK);
    CT_ASSERT_EQ(Crypto_Key_Check(0u), CRYPTO_E_KEY_NOT_VALID);
    CT_ASSERT_EQ(Crypto_KeyElementGet(1u, CRYPTO_KE_CIPHER_KEY, out, &outLen),
                 E_OK);
    CT_ASSERT_MEM(out, k, sizeof(k));
}

void test_key_dets(void)
{
    uint8  v[16] = {0};
    uint8  out[16];
    uint32 outLen = sizeof(out);

    ct_DriverInit();
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyElementSet(99u, 1u, v, sizeof(v)), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, 99u, v, sizeof(v)), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, 1u, NULL, sizeof(v)), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, 1u, v, 0u), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_VALUE);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeyElementGet(0u, 5u, NULL, &outLen), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_POINTER);
    Det_TestReset();
    CT_ASSERT_EQ(Crypto_KeySetValid(99u), E_NOT_OK);
    CT_ASSERT_EQ(Det_LastErrorId, CRYPTO_E_PARAM_HANDLE);
    (void)out;
}

void test_persist_restore(void)
{
    uint8   k[16];
    whKeyId id = 0;

    ct_DriverInit();
    fillSeq(k, sizeof(k));
    CT_ASSERT_EQ(Crypto_KeyElementSet(0u, CRYPTO_KE_CIPHER_KEY, k, sizeof(k)),
                 E_OK);
    CT_ASSERT_EQ(Crypto_KeySetValid(0u), E_OK);

    /* drop it from the HSM cache so only the NVM copy is left, then re-run
     * Init against the same server: key 0 comes back valid from NVM */
    CT_ASSERT_EQ(wh_Client_KeyEvict(ct_Client(), Crypto_Wh_KeyId(0u, 0u)),
                 WH_ERROR_OK);
    ct_DriverInit();
    CT_ASSERT(Crypto_IsInitialized() == TRUE);
    CT_ASSERT_EQ(Crypto_Key_Check(0u), E_OK);
    CT_ASSERT_EQ(Crypto_Key_HsmId(0u, CRYPTO_KE_CIPHER_KEY, &id), E_OK);
    CT_ASSERT_EQ(id, Crypto_Wh_KeyId(0u, 0u));
    /* a non-persistent key does not come back */
    CT_ASSERT_EQ(Crypto_Key_Check(1u), CRYPTO_E_KEY_NOT_VALID);
}
