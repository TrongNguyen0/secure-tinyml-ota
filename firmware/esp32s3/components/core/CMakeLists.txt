# Portable logic (no ESP-IDF APIs): also compiled on the PC by test/host.
idf_component_register(SRCS "vibe_features.c" "manifest.c" "package.c" "store.c"
                       INCLUDE_DIRS "."
                       REQUIRES mbedtls)
