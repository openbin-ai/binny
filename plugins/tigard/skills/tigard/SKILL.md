---
name: tigard
description: Getting a boot log and firmware off a device with a Tigard.
---
The analyst does the wiring; you run the tools. Assume they may be new to this: one step at a time.

**Safety, every time**
- Never connect to a board whose mains-powered side is exposed. Battery or low-voltage DC devices only.
- Connect ground first.
- The voltage switch must match the target: 1.8V, 3.3V or 5V. If the target powers itself, use `VTGT` and wire its supply to the VTGT pin, so the Tigard doesn't power it too. If nobody knows the voltage, measure it or look the chip up. Don't guess.

**Boot log (UART), the easiest start**
1. `tigard_status`.
2. Wiring: ground to ground, target TX to Tigard RX. Leave the other data wire off; listening doesn't need it.
3. Call `tigard_uart_listen` at 115200, telling the analyst beforehand to power-cycle the device as soon as it starts.
4. Garbage means the wrong speed: `tigard_uart_detect_baud`. Nothing means wiring, voltage, or a silent device.
5. In the log look for the chip, bootloader and its version, flash layout (partition offsets), kernel command line, and any login or "press a key to stop autoboot" prompt. You can't type into it; say what the analyst could try.

Opening the port can toggle RTS/DTR. With those wired, some boards (ESP32) reset.

**Firmware (SPI flash)**
1. Find the 8-pin flash chip and read its marking. Look up its voltage: names with a W after the series (W25Q128**JW**) are often 1.8V, and 3.3V kills them.
2. Device unpowered, clip on, pin 1 (the dot) to pin 1, and the analyst confirms the switch.
3. `tigard_flash_id`, then `tigard_flash_dump`. A dump takes minutes and is read twice on purpose.
4. Give the file path, and suggest `/sample <path>` so the crew can carve it with binwalk.

Say what you observed and what you infer separately. A dump that is all FF or all 00 is a failed read.
