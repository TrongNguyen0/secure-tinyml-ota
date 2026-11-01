#!/usr/bin/env bash
# Builds the node (MCUboot + app, sysbuild) inside the Zephyr CI image:
#   docker run --rm -v <giai-doan-2>:/src -v sto-zephyr-ws:/ws zephyrprojectrtos/ci:v0.29.4 \
#       bash /src/firmware/stm32-node/build.sh
# The Zephyr workspace (v4.4.2 + the few modules west.yml allows) lives in the volume, outside the repo.
# Outputs in firmware/stm32-node/build: stm32-node/zephyr/zephyr.signed.bin (what tools/release.py node takes)
# and merged.hex (bootloader + app, for the first flash over ST-Link).
set -euo pipefail
WS=/ws
mkdir -p $WS
rm -rf $WS/stm32-node
cp -r /src/firmware/stm32-node $WS/stm32-node
rm -rf $WS/stm32-node/build
cd $WS
[ -d .west ] || west init -l stm32-node
west update --narrow -o=--depth=1 >/dev/null
if [ ! -f /src/keys/mcuboot_ec256.pem ]; then
    mkdir -p /src/keys
    python3 bootloader/mcuboot/scripts/imgtool.py keygen -k /src/keys/mcuboot_ec256.pem -t ecdsa-p256
    echo "created keys/mcuboot_ec256.pem: back it up offline (MCUboot on the node accepts nothing else)"
fi
west build -b nucleo_l476rg --sysbuild stm32-node -d /src/firmware/stm32-node/build -p auto -- \
    -DSB_CONFIG_BOOT_SIGNATURE_KEY_FILE=\"/src/keys/mcuboot_ec256.pem\"
B=/src/firmware/stm32-node/build
# one file for the first flash over ST-Link (sysbuild only merges automatically on some vendors)
python3 zephyr/scripts/build/mergehex.py -o $B/merged.hex $B/mcuboot/zephyr/zephyr.hex     $B/stm32-node/zephyr/zephyr.signed.hex
ls -l $B/stm32-node/zephyr/zephyr.signed.bin $B/merged.hex
python3 bootloader/mcuboot/scripts/imgtool.py verify -k /src/keys/mcuboot_ec256.pem $B/stm32-node/zephyr/zephyr.signed.bin
