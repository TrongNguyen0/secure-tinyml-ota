#!/usr/bin/env bash
# Runs every test this repo has. Needs Python (.venv, requirements.txt) and Docker.
#   scripts/test_all.sh               everything
#   scripts/test_all.sh --quick       skip the firmware build and the end-to-end test
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
# .venv in this phase or one level up (shared by both phases)
for v in .venv/Scripts/python .venv/bin/python ../.venv/Scripts/python ../.venv/bin/python; do
    [ -x "$v" ] && PY=${PY:-$v} && break
done
PY=${PY:-python}
export MSYS_NO_PATHCONV=1 TF_CPP_MIN_LOG_LEVEL=3 PYTHONWARNINGS=ignore
QUICK=${1:-}
step() { printf '\n== %s\n' "$*"; }

step "1/6 model (synthetic data until real recordings exist)"
[ -n "$(ls ml/data/*.npy 2>/dev/null)" ] || "$PY" ml/synth.py --out ml/data
[ -f ml/out/model.pkg ] || "$PY" ml/train.py --data ml/data --out ml/out
step "2/6 fixtures for the C tests"
"$PY" tests/fixtures/make_fixtures.py
step "3/6 python tests (ml, tools, server)"
"$PY" -m pytest -q tests/python server/fota/tests
step "4/6 C host tests (core logic, power-cut injection, TensorFlow Lite Micro inference)"
docker build -q -t sto-host firmware/esp32s3/test/host >/dev/null
docker run --rm -v "$ROOT:/src" -w /src sto-host bash firmware/esp32s3/test/host/run.sh
if [ "$QUICK" = "--quick" ]; then echo; echo "quick run: firmware build and e2e skipped"; exit 0; fi
step "5/6 firmware build (ESP-IDF v5.5.6)"
docker run --rm -v "$ROOT:/project" -w /project/firmware/esp32s3 espressif/idf:v5.5.6 \
    bash -c "idf.py build > build.log 2>&1 || { tail -40 build.log; exit 1; }; grep 'binary size' build.log; rm build.log"     2>&1 | grep -E "binary size|error|FAILED"
step "6/6 end-to-end (pi-server Caddy + fota + simulated device)"
"$PY" tests/e2e/run_e2e.py 2>&1 | grep -E "PASS|FAIL|SKIP|checks passed"
echo; echo "all tests passed"
