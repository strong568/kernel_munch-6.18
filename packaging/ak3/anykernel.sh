### AnyKernel3 script for ACK 6.18 on the POCO F4 (munch)
## AnyKernel3 by osm0sis @ xda-developers

properties() { '
kernel.string=Celestine Fork 6.18 for POCO F4 (munch)
do.devicecheck=1
do.modules=0
do.systemless=0
do.cleanup=1
do.cleanuponabort=0
device.name1=munch
device.name2=munchin
device.name3=
device.name4=
device.name5=
supported.versions=
supported.patchlevels=
supported.vendorpatchlevels=
'; } # end properties

## boot: Image, the ramdisk of the slot stays
BLOCK=boot;
IS_SLOT_DEVICE=1;
SLOT_SELECT=active;
RAMDISK_COMPRESSION=auto;
PATCH_VBMETA_FLAG=0;
NO_MAGISK_CHECK=1;

. tools/ak3-core.sh;

## ROM variant for the display panel dimensions: MIUI/HyperOS scales
## gesture thresholds (e.g. swipe-to-reply) from the reported panel
## physical size and needs 700x1550 (dtbo_oem), AOSP/CLO uses the
## 70x155 from the device tree (dtbo_def). The kernel reads the
## choice from the e404_args command line token, as on E404.
## Volume keys override the auto-detection for 8 seconds.
dtbo_variant=dtbo_def;
miprops="$(file_getprop /vendor/build.prop "ro.vendor.miui.build.region" 2>/dev/null)";
if [ -z "$miprops" ]; then
  miprops="$(file_getprop /product/etc/build.prop "ro.miui.build.region" 2>/dev/null)";
fi;
case "$miprops" in
  cn|in|ru|id|eu|tr|tw|gb|global|mx|jp|kr|lm|cl|mi)
    dtbo_variant=dtbo_oem;
    ;;
esac;
ui_print " ";
ui_print " ROM/DTBO variant: $dtbo_variant (auto-detected)";
ui_print "  (Vol +) AOSP/CLO  (Vol -) MIUI/HyperOS";
ui_print "  ! Timeout in 8 seconds keeps auto-detection";
timeout_end=$(( $(date +%s) + 8 ));
while [ "$(date +%s)" -lt "$timeout_end" ]; do
  key_event=$(timeout 0.2 getevent -qlc 1 2>/dev/null);
  case "$key_event" in
    *KEY_VOLUMEUP*)
      dtbo_variant=dtbo_def;
      ui_print "  Selected: AOSP/CLO (dtbo_def)";
      break;
      ;;
    *KEY_VOLUMEDOWN*)
      dtbo_variant=dtbo_oem;
      ui_print "  Selected: MIUI/HyperOS (dtbo_oem)";
      break;
      ;;
  esac;
done;
ui_print " Applying variant: $dtbo_variant";

split_boot;
flash_boot;

## vendor_boot: dtb, the ramdisk of the slot stays
BLOCK=vendor_boot;
reset_ak;

split_boot;
# the command line of the stock kernel has a bounce buffer of 4 MiB only
patch_cmdline "swiotlb=2048" "";
patch_cmdline "panic=5" "panic=5";
# debug switches of older zips of this kernel
patch_cmdline "nmi_watchdog=panic" "";
patch_cmdline "sysctl.kernel.softlockup_panic=1" "";
# full kernel log, only mkzip.sh LOG=1 switches it on
patch_cmdline "ignore_loglevel" "";
patch_cmdline "log_buf_len=16M" "";
# display panel dimension variant chosen above
patch_cmdline "e404_args" "e404_args=$dtbo_variant";
flash_boot;

## dtbo
flash_generic dtbo;
