#!/usr/bin/env bash
# Builds and runs the host C tests (inside test/host/Dockerfile; scripts/test_all.sh does this).
#   run.sh          everything
#   run.sh core     only test_core + the Python cross-check
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p build
CORE=../../components/core
DETOOLS=../../components/detools
FIXTURES=../../../../tests/fixtures/out
SAN="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"
DETOOLS_DEFS="-DDETOOLS_CONFIG_FILE_IO=0 -DDETOOLS_CONFIG_COMPRESSION_LZMA=0 -DDETOOLS_CONFIG_COMPRESSION_CRLE=0"

# Core logic: formats, crypto, A/B store, delta, BLE transfer, request signing, SMP, adaptation, fuzzing.
gcc -std=gnu11 $SAN -w $DETOOLS_DEFS -I"$DETOOLS" -c "$DETOOLS/detools.c" -o build/detools.o
gcc -std=gnu11 $SAN -w -I"$DETOOLS" -c "$DETOOLS/heatshrink_decoder.c" -o build/heatshrink.o
gcc -std=gnu11 $SAN -Wall -Wextra -Werror -Wno-unused-parameter $DETOOLS_DEFS -I"$CORE" -I"$DETOOLS" test_core.c "$CORE"/*.c \
    build/detools.o build/heatshrink.o -lmbedcrypto -lm -o build/test_core
./build/test_core "$FIXTURES"
python3 ../../../../tests/fixtures/check_from_c.py  # C output vs the server's verifier and the smp package
[ "${1:-}" = core ] && exit 0

# Inference path with the firmware's own TensorFlow Lite Micro sources (fetched by the firmware build:
# `idf.py build` once creates managed_components/). Reference kernels replace ESP-NN on the PC.
TFLM=../../managed_components/espressif__esp-tflite-micro
if [ ! -d "$TFLM" ]; then
    echo "skip test_infer: $TFLM missing (build the firmware once)"
    exit 0
fi
if [ ! -f "$FIXTURES/model.pkg" ]; then
    echo "skip test_infer: no trained model in fixtures (ml/train.py, then make_fixtures.py)"
    exit 0
fi
TFLM_FLAGS="-std=gnu++17 -O1 -g -fsanitize=address -fno-omit-frame-pointer -DTF_LITE_STATIC_MEMORY
    -DTF_LITE_DISABLE_X86_NEON -fno-rtti -fno-exceptions -w -I$TFLM -I$TFLM/third_party/gemmlowp
    -I$TFLM/third_party/flatbuffers/include -I$TFLM/third_party/ruy -I$TFLM/third_party/kissfft"
if [ ! -f build/libtflm.a ]; then
    echo "building TensorFlow Lite Micro for the host (once)..."
    mkdir -p build/tflm
    M=tensorflow/lite/micro
    SRCS="$(for f in debug_log flatbuffer_utils memory_helpers micro_allocation_info micro_allocator micro_context \
                micro_interpreter_context micro_interpreter_graph micro_interpreter micro_log micro_op_resolver \
                micro_profiler micro_resource_variable micro_time micro_utils recording_micro_allocator system_setup; do
                echo $M/$f.cc; done)
        $(cd $TFLM && ls $M/kernels/*.cc $M/tflite_bridge/*.cc)
        tensorflow/lite/kernels/kernel_util.cc $M/memory_planner/greedy_memory_planner.cc
        $M/memory_planner/linear_memory_planner.cc
        $(cd $TFLM && ls $M/arena_allocator/*.cc | grep -v _test)
        tensorflow/lite/core/c/common.cc tensorflow/lite/core/api/flatbuffer_conversions.cc
        tensorflow/lite/core/api/tensor_utils.cc tensorflow/lite/kernels/internal/common.cc
        tensorflow/lite/kernels/internal/quantization_util.cc tensorflow/lite/kernels/internal/portable_tensor_utils.cc
        tensorflow/lite/kernels/internal/tensor_utils.cc tensorflow/lite/kernels/internal/tensor_ctypes.cc
        tensorflow/lite/kernels/internal/reference/portable_tensor_utils.cc
        tensorflow/compiler/mlir/lite/core/api/error_reporter.cc tensorflow/compiler/mlir/lite/schema/schema_utils.cc"
    echo $SRCS | tr ' ' '\n' | grep -v '_test.cc$' | \
        xargs -P "$(nproc)" -I{} sh -c 'g++ $0 -c "'$TFLM'/{}" -o "build/tflm/$(echo {} | tr / _).o"' "$TFLM_FLAGS"
    ar rcs build/libtflm.a build/tflm/*.o
fi
gcc -std=gnu11 -O1 -g -fsanitize=address -fno-omit-frame-pointer -I"$CORE" -c "$CORE/package.c" -o build/package.o
gcc -std=gnu11 -O1 -g -fsanitize=address -fno-omit-frame-pointer -I"$CORE" -c "$CORE/vibe_features.c" -o build/features.o
g++ $TFLM_FLAGS -Wall -I"$CORE" -I../../components/infer test_infer.cc ../../components/infer/infer.cc \
    build/package.o build/features.o build/libtflm.a -lm -o build/test_infer
./build/test_infer "$FIXTURES"
