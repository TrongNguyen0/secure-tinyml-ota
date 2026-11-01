# detools 0.53.0 (BSD-2-Clause, see LICENSE) + heatshrink decoder (ISC), vendored unchanged from
# https://github.com/eerimoq/detools/tree/0.53.0/c. Only "none" and "heatshrink" compression are compiled in.
idf_component_register(SRCS "detools.c" "heatshrink_decoder.c" INCLUDE_DIRS ".")
target_compile_definitions(${COMPONENT_LIB} PUBLIC DETOOLS_CONFIG_FILE_IO=0 DETOOLS_CONFIG_COMPRESSION_LZMA=0
                           DETOOLS_CONFIG_COMPRESSION_CRLE=0)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-function -Wno-unused-variable)
