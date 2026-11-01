# Host toolchain for the C tests: gcc + mbedTLS 3.6 (same major version as ESP-IDF 5.5), plus what the
# TensorFlow Lite Micro host build needs.
FROM debian:trixie
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libmbedtls-dev git ca-certificates curl unzip python3 python3-pil python3-numpy \
    && rm -rf /var/lib/apt/lists/*
