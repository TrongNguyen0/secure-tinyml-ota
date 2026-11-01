#!/usr/bin/env bash
# Builds the secure profile (sdkconfig.defaults + sdkconfig.secure) into firmware/esp32s3/build-secure, creating
# the Secure Boot signing key on first use. Building is harmless; FLASHING the result burns eFuses (see README).
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
export MSYS_NO_PATHCONV=1
IDF="docker run --rm -v $ROOT:/project -w /project/firmware/esp32s3 espressif/idf:v5.5.6"
if [ ! -f keys/secure_boot_signing_key.pem ]; then
    mkdir -p keys
    $IDF espsecure.py generate_signing_key --version 2 --scheme rsa3072 /project/keys/secure_boot_signing_key.pem
    echo "created keys/secure_boot_signing_key.pem: BACK IT UP OFFLINE (boards that trust it accept nothing else)"
fi
$IDF bash -c 'idf.py -B build-secure -D SDKCONFIG=build-secure/sdkconfig \
    -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.secure" build > build-secure.log 2>&1 \
    || { tail -40 build-secure.log; exit 1; }; grep -E "binary size|signed" build-secure.log; rm build-secure.log
    espsecure.py verify_signature --version 2 --keyfile ../../keys/secure_boot_signing_key.pem \
        build-secure/secure_tinyml_ota.bin'
