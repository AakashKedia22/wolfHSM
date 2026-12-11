# usage: variant.py <in.syscfg> <out.syscfg> <ram|xip|xip_rl2>
# Drops the OSPI0 driver instance and the OSPI0 clock divider (the SBL owns the
# OSPI controller and its clock; the FLSOPSKD keyring backend needs neither).
# xip*: flash MPU region (128 MB at 0x60000000, executable, L1 cached); *rl2: RL2 over 0x60100000-0x60200000.
import sys, re
src, dst, v = sys.argv[1:4]
lines = open(src).read().split('\n')
out = [l for l in lines if not re.match(r'\s*(const ospi|const ospi1|ospi1\.|const divider29|divider29\.)', l)]
t = '\n'.join(out)
assert 'ospi' not in t.lower(), [l for l in out if 'ospi' in l.lower()]
if not v.startswith('ram'):
    a = 'const mpu_armv79        = mpu_armv7.addInstance();\n'
    assert t.count(a) == 1
    t = t.replace(a, a + 'const mpu_armv710       = mpu_armv7.addInstance();\n')
    t += ('\nmpu_armv710.$name             = "CONFIG_MPU_FLASH";\nmpu_armv710.baseAddr          = 0x60000000;\n'
          'mpu_armv710.size              = 27;\nmpu_armv710.accessPermissions = "Supervisor RD+WR, User RD";\n'
          'mpu_armv710.attributes        = "Cached";\n')
    if v.endswith('rl2'):
        t += ('\nconst RL2 = scripting.addModule("/optiflash/RL2/RL2", {}, false);\nconst RL21 = RL2.addInstance();\n'
              'RL21.$name = "RL20";\nRL21.cacheSize = "RL2_CACHESIZE_128K";\nRL21.memoryRegion = "SBL";\n'
              'RL21.rangeStart = 0x60100000;\nRL21.rangeEnd = 0x60200000;\nRL21.rangeEnd_2 = 0x60200000;\n'
              'RL21.memory_section.group = scripting.forceWrite(true);\n'
              'RL21.memory_section.load_to_memory = scripting.forceWrite("Memory");\n'
              'RL21.memory_section.select_multiple_regions = scripting.forceWrite(false);\n'
              'RL21.memory_section.split_across_memories = scripting.forceWrite(false);\n')
open(dst, 'w').write(t)
