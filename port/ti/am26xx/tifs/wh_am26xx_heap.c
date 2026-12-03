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
 * port/ti/am26xx/tifs/wh_am26xx_heap.c
 *
 * Extension RAM support for the wolfHSM server in the TIFS HSM runtime:
 * clearing the NOLOAD section and the wolfCrypt heap (XMALLOC_USER), built
 * on the TI DPL HeapP allocator so the HSMRt malloc heap is left alone.
 */

#include <stdint.h>
#include <string.h>

#include <kernel/dpl/HeapP.h>
#include <kernel/dpl/SystemP.h>

#include "wh_am26xx_hsmrt.h"

#ifndef WH_AM26XX_HEAP_SIZE
#define WH_AM26XX_HEAP_SIZE (128 * 1024)
#endif

/* Each block carries its usable size in front, for XREALLOC. 8 bytes keep
 * the user pointer 8-byte aligned. */
#define HDR_SIZE 8u

#ifdef WH_AM26XX_HSM_EXT_RAM
extern uint8_t __HSM_EXT_RAM_START[];
extern uint8_t __HSM_EXT_RAM_END[];
#endif

static uint8_t g_heapMem[WH_AM26XX_HEAP_SIZE]
    __attribute__((aligned(8))) WH_AM26XX_EXT_RAM;
static HeapP_Object g_heap;
static int          g_heapReady = 0;

void wh_Am26xx_ExtRamInit(void)
{
#ifdef WH_AM26XX_HSM_EXT_RAM
    memset(__HSM_EXT_RAM_START, 0,
           (size_t)(__HSM_EXT_RAM_END - __HSM_EXT_RAM_START));
#endif
}

int wh_Am26xx_ExtRamOverlaps(uintptr_t addr, size_t len)
{
#ifdef WH_AM26XX_HSM_EXT_RAM
    uintptr_t start = (uintptr_t)__HSM_EXT_RAM_START;
    uintptr_t end   = (uintptr_t)__HSM_EXT_RAM_END;

    if (len == 0) {
        return 0;
    }
    /* overflow of addr + len counts as overlap */
    if (addr + len < addr) {
        return 1;
    }
    return (addr < end) && (addr + len > start);
#else
    (void)addr;
    (void)len;
    return 0;
#endif
}

int wh_Am26xx_HeapInit(void)
{
    if (HeapP_construct(&g_heap, g_heapMem, sizeof(g_heapMem)) !=
        SystemP_SUCCESS) {
        return -1;
    }
    g_heapReady = 1;
    return 0;
}

void* XMALLOC(size_t n, void* heap, int type)
{
    uint8_t* p;

    (void)heap;
    (void)type;

    if ((g_heapReady == 0) || (n == 0) || (n > SIZE_MAX - HDR_SIZE)) {
        return NULL;
    }
    p = HeapP_alloc(&g_heap, n + HDR_SIZE);
    if (p == NULL) {
        return NULL;
    }
    *(size_t*)p = n;
    return p + HDR_SIZE;
}

void XFREE(void* p, void* heap, int type)
{
    (void)heap;
    (void)type;

    if ((p != NULL) && (g_heapReady != 0)) {
        (void)HeapP_free(&g_heap, (uint8_t*)p - HDR_SIZE);
    }
}

void* XREALLOC(void* p, size_t n, void* heap, int type)
{
    void*  q;
    size_t old;

    if (p == NULL) {
        return XMALLOC(n, heap, type);
    }
    if (n == 0) {
        XFREE(p, heap, type);
        return NULL;
    }
    q = XMALLOC(n, heap, type);
    if (q != NULL) {
        old = *(size_t*)((uint8_t*)p - HDR_SIZE);
        memcpy(q, p, (old < n) ? old : n);
        XFREE(p, heap, type);
    }
    return q;
}
