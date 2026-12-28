# 6.18 kernel for the POCO F4 (munch)

One command builds the kernel, both device trees and the zip for the recovery, in the same way as the published builds:

```
git clone --depth 1 -b android17-6.18 https://github.com/olzhas0986/kernel_munch-6.18.git
cd kernel_munch-6.18
munch/build.sh
```

The zip is `out/<version>-munch.zip`. It contains `Image`, `dtb` and `dtbo.img`.

**These three belong together.** Do not mix them with the ones of another kernel, the phone may then stop at the logo or in fastboot. Back up `boot`, `vendor_boot` and `dtbo` before you flash, going back needs all three.

## Needed

- clang and lld. The published builds use clang 23.1.7; other versions are not tested by us.
- git, make, python3, bc, flex, bison, pahole and the headers of openssl and libelf.
- About 10 GB of free space.

## Settings

| Variable | Meaning |
|---|---|
| `CC="ccache clang"` | build with ccache |
| `JOBS=8` | number of parallel jobs |
| `AK3=DIR` | use a local clone of AnyKernel3, it must contain the commit named in `build.sh` |
| `KPTOOLS=FILE KPIMG=FILE` | patch the Image with KernelPatch, for KPM modules |

The first argument is the output directory, `out` by default.

KernelPatch is not part of this tree. Build `kptools` and `kpimg` from https://github.com/olzhas0986/KPatch-Next-EXP, its README has the steps. Builds without it work the same, only without KPM.

## Building by hand

The configuration is `gki_defconfig` + `munch-camera.fragment` + `munch.fragment`, merged by `scripts/kconfig/merge_config.sh`. A build with `gki_defconfig` alone does not start on this phone.

| File in the zip | Source |
|---|---|
| `Image` | `arch/arm64/boot/Image` |
| `dtb` | `sm8250-xiaomi-munch-base.dtb` |
| `dtbo.img` | `sm8250-xiaomi-munch-overlay.dtbo`, packed by `munch/mkdtboimg.py` |

`sm8250-xiaomi-munch.dtb` is both parts merged. Do not flash it.
