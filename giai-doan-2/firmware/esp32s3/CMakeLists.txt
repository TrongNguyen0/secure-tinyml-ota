# Firmware sequence number (the anti-rollback counter) = version.txt. Bump it for every firmware release.
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
project(secure_tinyml_ota)
