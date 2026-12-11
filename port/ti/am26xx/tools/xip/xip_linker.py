# usage: xip_linker.py <linker_wh_test.cmd> <out.cmd>  - suite linker for XIP + RL2:
# .text/.rodata in FLASH (1 MB at 0x60100000), .rodata.cfg (MPU table) in OCRAM, 128 KB RL2 bank in SBL RAM
import sys
src, dst = sys.argv[1:3]
t = open(src).read()
old = '''    GROUP  :   {
    .text : {
    } palign(8)
    .rodata : {
    } palign(8)
    } > OCRAM_HI
'''
new = '''    .rodata.cfg : {
    } palign(8) > OCRAM

    .text : {
    } palign(8) > FLASH
    /* own ELF segment: the flash writer only takes XIP segments that start
     * on a 128 KB erase block */
    .rodata : {
    } palign(0x20000) > FLASH

    GROUP (NOLOAD) :   {
    .rl2CacheBank: { . = . + 131072;} palign(4096)
    } > SBL
    RUN_START(__RL2_r5fss00_cachebank_start)
    RUN_END(__RL2_r5fss00_cachebank_end)
'''
assert t.count(old) == 1
t = t.replace(old, new)
o2 = 'FLASH   : ORIGIN = 0x60100000 , LENGTH = 0x80000'
assert t.count(o2) == 1
t = t.replace(o2, 'FLASH   : ORIGIN = 0x60100000 , LENGTH = 0x100000')
open(dst, 'w').write(t)
