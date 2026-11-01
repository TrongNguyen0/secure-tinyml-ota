#!/usr/bin/env bash
# Runs every test of phase 2. Needs Python (.venv, requirements.txt) and Docker.
#   scripts/test_all.sh               everything except the STM32 node build
#   scripts/test_all.sh --quick       skip firmware builds and the end-to-end test
#   scripts/test_all.sh --node        everything, plus the Zephyr/MCUboot node build (large first download)
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
for v in .venv/Scripts/python .venv/bin/python ../.venv/Scripts/python ../.venv/bin/python; do
    [ -x "$v" ] && PY=${PY:-$v} && break
done
PY=${PY:-python}
export MSYS_NO_PATHCONV=1 TF_CPP_MIN_LOG_LEVEL=3 PYTHONWARNINGS=ignore
MODE=${1:-}
step() { printf '\n== %s\n' "$*"; }
quiet_idf() { grep -E "binary size|error|FAILED|valid|verification" || true; }

step "1/8 models (synthetic data until real recordings exist)"
[ -n "$(ls ml/data/*.npy 2>/dev/null)" ] || "$PY" ml/synth.py --out ml/data
[ -f ml/out/model.pkg ] || "$PY" ml/train.py --data ml/data --out ml/out
step "2/8 fixtures for the C tests (COSE manifests, packages, delta patches, SMP frames)"
docker build -q -t sto-host2 firmware/esp32s3/test/host >/dev/null
"$PY" tests/fixtures/make_fixtures.py
step "3/8 python tests (ml, tools, server)"
"$PY" -m pytest -q tests/python server/fota/tests
if [ "$MODE" != "--quick" ]; then
    step "4/8 firmware build (ESP-IDF v5.5.6)"
    docker run --rm -v "$ROOT:/project" -w /project/firmware/esp32s3 espressif/idf:v5.5.6 \
        bash -c "idf.py build > build.log 2>&1 || { tail -40 build.log; exit 1; }; grep 'binary size' build.log; rm build.log" \
        2>&1 | quiet_idf
    step "5/8 secure profile build (Secure Boot v2, flash encryption, anti-rollback) + signature check"
    bash scripts/build_secure.sh 2>&1 | quiet_idf
fi
step "6/8 C host tests (core, power cuts, delta, BLE transfer, signing, SMP, fuzzing, TFLite Micro)"
docker run --rm -v "$ROOT:/src" -w /src sto-host2 bash firmware/esp32s3/test/host/run.sh
if [ "$MODE" = "--quick" ]; then echo; echo "quick run: builds and e2e skipped"; exit 0; fi
step "7/8 end-to-end (pi-server Caddy + fota + simulated fleet, rollouts)"
"$PY" tests/e2e/run_e2e.py 2>&1 | grep -E "PASS|FAIL|SKIP|delta:|canary|checks passed"
if [ "$MODE" = "--node" ]; then
    step "8/8 STM32 node (Zephyr v4.4.2 + MCUboot, sysbuild)"
    docker run --rm -v "$ROOT:/src" -v sto-zephyr-ws:/ws zephyrprojectrtos/ci:v0.29.4 \
        bash /src/firmware/stm32-node/build.sh 2>&1 | tail -4
fi
echo; echo "all tests passed"
