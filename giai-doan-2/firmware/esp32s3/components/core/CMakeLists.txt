# Portable logic (no ESP-IDF APIs): also compiled on the PC by test/host.
idf_component_register(SRCS "vibe_features.c" "manifest.c" "package.c" "store.c" "cbor.c" "cose.c" "delta.c"
                            "reqsig.c" "adapt.c" "blexfer.c" "smp.c"
                       INCLUDE_DIRS "."
                       REQUIRES mbedtls detools)
