# Host toolchain for the C tests: gcc + mbedTLS 3.6 (same major version as ESP-IDF 5.5), plus what the
# TensorFlow Lite Micro host build needs.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libmbedtls-dev git ca-certificates curl unzip python3 python3-pil python3-numpy \
    && rm -rf /var/lib/apt/lists/*
# Phase 2: detools (delta patches, also used by tools/delta.py on Windows), cbor2 + smp for cross-checks.
RUN apt-get update && apt-get install -y --no-install-recommends python3-pip python3-dev && rm -rf /var/lib/apt/lists/* \
    && pip3 install --break-system-packages --no-cache-dir detools==0.53.0 cbor2==5.9.0 smp==4.1.0 cryptography
