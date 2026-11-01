if(NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/update_pub.pem)
    message(FATAL_ERROR "main/update_pub.pem is missing: run `python tools/keygen.py` from the repo root")
endif()

idf_component_register(SRCS "main.c" "config.c" "net.c" "sensor.c" "model.c" "updater.c" "telemetry.c" "ble.c" "identity.c"
                            "install.c" "node.c"
                       INCLUDE_DIRS "."
                       REQUIRES core infer adxl345 nvs_flash esp_wifi esp_netif esp_event esp_http_client
                                esp_partition app_update esp_app_format esp_timer esp_driver_uart esp_driver_gpio bt mbedtls efuse
                       EMBED_TXTFILES update_pub.pem)
