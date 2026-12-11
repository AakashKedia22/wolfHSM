#!/bin/zsh
# Build the hsm_services wolfHSM client (suite or console) as a RAM or XIP image,
# and the 8D OSPI SBL that boots it.
#
#   build.sh app <ram|xip|xip_rl2> [make args ...]   e.g. WOLFHSM_TEST=console
#   build.sh sbl [hsmRtImg.h directory]              8D OSPI SBL; with a directory,
#                                                    that HSMRt image is embedded
#
# Environment: MCU_PLUS_SDK_PATH (MCU+ SDK for AM263Px), OUT (output directory,
# default ./out). Sources the SDK environment script if TI_ENV is set.
# The SDK example's example.syscfg is replaced only for the build and restored.
set -e
HERE=${0:A:h}
WOLFHSM_PATH=${WOLFHSM_PATH:-${HERE:h:h:h:h:h}}
: ${MCU_PLUS_SDK_PATH:?set MCU_PLUS_SDK_PATH to the MCU+ SDK for AM263Px}
OUT=${OUT:-$PWD/out}; mkdir -p $OUT
[ -n "$TI_ENV" ] && source $TI_ENV >/dev/null 2>&1

restore() { [ -f $1.orig ] && mv $1.orig $1; }

case "$1" in
app)
  V=$2; shift 2
  E=$MCU_PLUS_SDK_PATH/examples/drivers/hsmclient/hsm_services/am263px-cc/r5fss0-0_nortos
  cp $E/example.syscfg $E/example.syscfg.orig
  trap "restore $E/example.syscfg" EXIT
  # OSPI0 driver out (the SBL owns the controller), MPU flash window and RL2 for XIP
  python3 $HERE/variant.py $E/example.syscfg.orig $E/example.syscfg $V
  L=()
  if [[ $V != ram* ]]; then
    python3 $HERE/xip_linker.py $WOLFHSM_PATH/port/ti/am26xx/mcu/linker_wh_test.cmd $OUT/linker_xip.cmd
    L=(LNK_FILES_common=$OUT/linker_xip.cmd)
  fi
  cd $E/ti-arm-clang
  A=(-s PROFILE=release DEVICE_TYPE=HS WOLFHSM_PATH=$WOLFHSM_PATH WOLFHSM_TEST=suite WH_BLOBSTORE=flsopskd $L "$@")
  make $A clean >/dev/null 2>&1 || true; rm -rf obj generated hsm_services.release.*(N)
  # the first pass of a clean TI example build fails on the generated objects
  make $A all >$OUT/build_$V.log 2>&1 || true
  make $A all >>$OUT/build_$V.log 2>&1
  O=hsm_services.release
  cp $O.mcelf.hs $OUT/wh_$V.mcelf.hs; cp $O.map $OUT/wh_$V.map
  [ -s $O.mcelf_xip ] && cp $O.mcelf_xip $OUT/wh_$V.mcelf_xip
  grep -E "^\.(text|rodata) " $O.map | tr -s ' '
  ls -l $OUT/wh_$V.*
  ;;
sbl)
  E=$MCU_PLUS_SDK_PATH/examples/drivers/boot/sbl_ospi_multicore_elf/am263px-lp/r5fss0-0_nortos
  cp $E/example.syscfg $E/example.syscfg.orig
  trap "restore $E/example.syscfg" EXIT
  cp $HERE/sbl_ospi_multicore_elf_8d.syscfg $E/example.syscfg
  INC=""; [ -n "$2" ] && INC="-I$2"
  cd $E/ti-arm-clang
  A=(-s DEVICE_TYPE=HS DEBUG_TIFS=no DEBUG_OPTION=DBG_PUBLIC_ENABLE CFLAGS_release="-Os $INC")
  make $A clean >/dev/null 2>&1 || true
  make $A all >$OUT/build_sbl.log 2>&1 || true
  make $A all >>$OUT/build_sbl.log 2>&1
  cp sbl_ospi_multicore_elf.release.hs.tiimage $OUT/sbl_ospi_8d.hs.tiimage
  ls -l $OUT/sbl_ospi_8d.hs.tiimage
  ;;
*)
  sed -n '2,12p' $0; exit 1 ;;
esac
