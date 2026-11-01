#include "adxl345.h"

#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

#define REG_DEVID 0x00
#define REG_BW_RATE 0x2C
#define REG_POWER_CTL 0x2D
#define REG_INT_ENABLE 0x2E
#define REG_INT_MAP 0x2F
#define REG_INT_SOURCE 0x30
#define REG_DATA_FORMAT 0x31
#define REG_DATAX0 0x32
#define REG_FIFO_CTL 0x38
#define REG_FIFO_STATUS 0x39

#define WATERMARK 16

static const char *TAG = "adxl345";
static spi_device_handle_t dev;
static SemaphoreHandle_t irq;

static esp_err_t xfer(uint8_t cmd, uint8_t *data, size_t n, bool read)
{
    uint8_t tx[8] = {cmd}, rx[8];
    if (n > 7)
        return ESP_ERR_INVALID_SIZE;
    if (!read)
        for (size_t i = 0; i < n; i++)
            tx[1 + i] = data[i];
    spi_transaction_t t = {.length = 8 * (n + 1), .tx_buffer = tx, .rx_buffer = rx};
    esp_err_t e = spi_device_polling_transmit(dev, &t);
    if (e == ESP_OK && read)
        for (size_t i = 0; i < n; i++)
            data[i] = rx[1 + i];
    return e;
}

static esp_err_t wr(uint8_t reg, uint8_t v) { return xfer(reg & 0x3F, &v, 1, false); }

static esp_err_t rd(uint8_t reg, uint8_t *v, size_t n)
{
    return xfer(0x80 | (n > 1 ? 0x40 : 0) | (reg & 0x3F), v, n, true);  /* read bit, multi-byte bit */
}

static void IRAM_ATTR on_int(void *arg)
{
    BaseType_t woken = pdFALSE;
    xSemaphoreGiveFromISR(irq, &woken);
    if (woken)
        portYIELD_FROM_ISR();
}

esp_err_t adxl345_init(const adxl345_pins_t *p)
{
    spi_bus_config_t bus = {.sclk_io_num = p->sclk, .mosi_io_num = p->mosi, .miso_io_num = p->miso,
                            .quadwp_io_num = -1, .quadhd_io_num = -1, .max_transfer_sz = 16};
    ESP_RETURN_ON_ERROR(spi_bus_initialize(SPI2_HOST, &bus, SPI_DMA_DISABLED), TAG, "spi bus");
    spi_device_interface_config_t cfg = {.mode = 3, .clock_speed_hz = 5 * 1000 * 1000, .spics_io_num = p->cs,
                                         .queue_size = 1};
    ESP_RETURN_ON_ERROR(spi_bus_add_device(SPI2_HOST, &cfg, &dev), TAG, "spi device");

    uint8_t id = 0;
    ESP_RETURN_ON_ERROR(rd(REG_DEVID, &id, 1), TAG, "read id");
    if (id != 0xE5) {
        ESP_LOGE(TAG, "device id 0x%02x, expected 0xE5: check wiring", id);
        return ESP_ERR_NOT_FOUND;
    }
    ESP_RETURN_ON_ERROR(wr(REG_POWER_CTL, 0x00), TAG, "standby");
    ESP_RETURN_ON_ERROR(wr(REG_BW_RATE, 0x0F), TAG, "rate");          /* 3200 Hz */
    ESP_RETURN_ON_ERROR(wr(REG_DATA_FORMAT, 0x0B), TAG, "format");    /* FULL_RES, +-16 g, INT active high */
    ESP_RETURN_ON_ERROR(wr(REG_FIFO_CTL, 0x80 | WATERMARK), TAG, "fifo");  /* stream mode */
    ESP_RETURN_ON_ERROR(wr(REG_INT_MAP, 0x00), TAG, "int map");      /* everything on INT1 */
    ESP_RETURN_ON_ERROR(wr(REG_INT_ENABLE, 0x02 | 0x01), TAG, "int"); /* watermark, overrun */

    irq = xSemaphoreCreateBinary();
    gpio_config_t io = {.pin_bit_mask = 1ULL << p->int1, .mode = GPIO_MODE_INPUT, .intr_type = GPIO_INTR_POSEDGE};
    ESP_RETURN_ON_ERROR(gpio_config(&io), TAG, "int gpio");
    esp_err_t e = gpio_install_isr_service(0);
    if (e != ESP_OK && e != ESP_ERR_INVALID_STATE)  /* already installed elsewhere is fine */
        return e;
    ESP_RETURN_ON_ERROR(gpio_isr_handler_add(p->int1, on_int, NULL), TAG, "isr");
    return wr(REG_POWER_CTL, 0x08);  /* measure */
}

int adxl345_read(int16_t xyz[][3], int max, bool *overrun, uint32_t timeout_ms)
{
    /* The timeout also covers a missed edge: the FIFO is drained either way. */
    xSemaphoreTake(irq, pdMS_TO_TICKS(timeout_ms));
    uint8_t src = 0, status = 0;
    *overrun = rd(REG_INT_SOURCE, &src, 1) == ESP_OK && (src & 0x01);
    if (rd(REG_FIFO_STATUS, &status, 1) != ESP_OK)
        return 0;
    int n = status & 0x3F;
    if (n > max)
        n = max;
    for (int i = 0; i < n; i++) {
        uint8_t b[6];
        if (rd(REG_DATAX0, b, 6) != ESP_OK)  /* one 6-byte burst pops one FIFO entry */
            return i;
        for (int a = 0; a < 3; a++)
            xyz[i][a] = (int16_t)(b[2 * a] | b[2 * a + 1] << 8);
    }
    return n;
}
