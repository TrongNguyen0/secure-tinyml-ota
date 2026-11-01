/* STM32 node: an MCUboot device updated through the ESP32-S3 gateway (SMP over USART1), and the bench's energy
 * meter: INA219 samples (~500 Hz) streamed as CSV on the ST-Link console together with the ESP32-S3's
 * "update in progress" marker pin, for tools/energy.py.
 *
 * A new image runs in MCUboot's test mode: it confirms itself only after its self-check passes; otherwise the
 * next reset returns to the previous image. The gateway reads back the outcome (main/node.c). */
#include <app_version.h>
#include <zephyr/device.h>
#include <zephyr/dfu/mcuboot.h>
#include <zephyr/drivers/gpio.h>
#include <zephyr/drivers/sensor.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/printk.h>

static const struct device *const ina = DEVICE_DT_GET(DT_NODELABEL(ina219));
static const struct gpio_dt_spec marker = GPIO_DT_SPEC_GET(DT_PATH(zephyr_user), marker_gpios);

static bool self_check(void)
{
    struct sensor_value v;
    return device_is_ready(ina) && sensor_sample_fetch(ina) == 0 &&
           sensor_channel_get(ina, SENSOR_CHAN_VOLTAGE, &v) == 0;
}

int main(void)
{
    bool marker_ok = gpio_is_ready_dt(&marker) && gpio_pin_configure_dt(&marker, GPIO_INPUT) == 0;
    bool ok = self_check();

    if (!boot_is_img_confirmed()) {
        if (ok && boot_write_img_confirmed() == 0)
            printk("# new image %s confirmed\n", APP_VERSION_EXTENDED_STRING);
        else
            printk("# self-check failed: image NOT confirmed, MCUboot reverts at the next reset\n");
    }
    printk("# stm32-node %s (seq %d) energy log, columns: t_us,bus_mV,current_uA,marker\n",
           APP_VERSION_EXTENDED_STRING, APP_TWEAK);

    for (;;) {
        struct sensor_value v, i;
        if (ok && sensor_sample_fetch(ina) == 0 && sensor_channel_get(ina, SENSOR_CHAN_VOLTAGE, &v) == 0 &&
            sensor_channel_get(ina, SENSOR_CHAN_CURRENT, &i) == 0) {
            printk("%llu,%d,%d,%d\n", k_ticks_to_us_floor64(k_uptime_ticks()), (int)sensor_value_to_milli(&v),
                   (int)sensor_value_to_micro(&i), marker_ok ? gpio_pin_get_dt(&marker) : 0);
        }
        k_sleep(K_USEC(1500));  /* + ~0.5 ms of I2C: ~500 samples/s */
    }
    return 0;
}
