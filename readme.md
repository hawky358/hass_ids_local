# hass_ids_local

100% local Home Assistant integration for **IDS X-Series** alarm panels via MQTT Auto-Discovery—no HYYP module, no cloud servers, and no polling delays.

---

## What is hass_ids_local?
**hass_ids_local** is a local, offline replacement for the official **IDS HYYP module**, built specifically for **Home Assistant**. Using an  ESP8266 or ESP32 wired directly to the alarm panel's serial port, it exposes your alarm system over local MQTT without relying on IDS cloud servers or third-party apps.

It supports the same core day-to-day control as the HYYP module—arming, disarming, stay profiles, zone bypassing, PGM outputs, and event logs—while running completely on your local network with instant zone state feedback for automations.

> **HYYP vs. Local:** The IDS serial port is a point-to-point connection, so you can only use one at a time. Keep the official HYYP module if you want the HYYP mobile app and IDS cloud services, or unplug it and connect this ESP bridge for 100% local Home Assistant control.

---


## Features
* **Partitions (1–8):** Away Arm, Stay Arm (with Stay Profiles 1–4), Disarm, and live alarm/exit-delay state.
* **Zones (1–64):** Instant live PIR/sensor trigger updates (ideal for presence detection and Home Assistant automations), tamper status, and individual zone bypass switches (including automatic Stay Profile bypass reflection).
* **PGM Outputs (1–16):** Configurable Pulse or Latch switches in Home Assistant.
* **Event Log & Diagnostics:** Live panel event stream, system trouble sensors (AC, Battery, Siren, Tamper), and serial panel link status.
* **Arduino OTA:** Over-the-air firmware updates after initial USB flash.
* **Telnet Diagnostics (Optional):** Built-in Telnet console (`status`, `zones`, `partitions`, `profiles`, `mem`, raw bus monitor) when `DEBUG_MODE` is enabled.

---

## Panel Programming (Enable Serial Port)
The IDS X-Series requires a 6-digit serial security code programmed in **Installer Location 196** to authorize serial bus communication. Every authentication handshake scrambles `panelSerialCode` from `secrets.h` and verifies it against Location 196 before the panel will accept commands or stream status.

1. Enter Installer Mode on your keypad: `[Installer Code]` + `*` *(default installer code is `9999`)*
2. Go to Location 196: `196` + `*`
3. Enter any 6-digit number (e.g., `123456`) + `*` *(if replacing a working HYYP module and you already know its Location 196 code, you can keep the existing code)*
4. Exit Installer Mode: `#`
5. Enter that exact same 6-digit number as `panelSerialCode` in `secrets.h`.

> **Note:** If you flash an incorrect `panelSerialCode`, the panel increments an internal failed-attempt counter and may temporarily lock out serial authentication. After fixing `panelSerialCode` in `secrets.h`, power-cycle the panel and ESP if it does not immediately respond.


---

## Hardware & Wiring


### Requirements
* ESP8266 or ESP32 dev board *(developed and tested on ESP8266. ESP32 support is included via `board_compat.h` and compiles cleanly, though hardware-tested feedback on ESP32 is welcome)*
* **Bidirectional 3.3V ↔ 5V Logic Level Converter (Mandatory)**
* **Dedicated external 5V / 3.3V power supply for the ESP** (or stepped-down from the panel's `AUX 12V` terminals—**never** power the ESP board from the panel serial header VREF pin)

### Important Hardware Warnings
* **Verify Serial Header Pinout & `VREF` with a Multimeter:** Before connecting any wires, verify with a multimeter that your panel's serial header matches the `5V` `VREF` and `GND` pins shown below, altough unlikely, board revisions may vary. This pinout was  based on the HYYP module's connections which should be identical across all compatible panels.
* **DO NOT Power the ESP Board from the Serial Header:** The `5V` pin on the IDS serial header is strictly a **logic voltage reference (`VREF`)** for the logic level converter—not a power rail. Attempting to draw ESP/Wi-Fi current from it will brown out or damage the panel's serial interface.
* **TXB0108-type converters:** If your converter has an `OE` (output enable) pin, tie it to `3.3V`, otherwise its outputs stay disabled.
* **5V TTL Logic Levels:** The IDS X-Series serial header operates at **5V logic**. Connecting a 3.3V ESP GPIO directly without a logic level converter will damage your board.
* **Standalone Connection Only:** Connect the ESP directly to the panel's serial port **in place of** the HYYP module. Do **not** Y-split or run this in parallel with an active HYYP module (the UART bus is point-to-point and will suffer frame collisions).


### Pinout (`ESP` ↔ `LLC` ↔ `IDS X-Series Serial Header`)

- The first photo below shows the actual serial header pinout on an **IDS X-Series** board
 - The second images is an example wiring diagram using the **WeMos D1 Mini (ESP8266)** used during development *(verify GPIO pinouts if you are using a different board)*. 
 - Follow the pinout table underneath to ensure all connections between your ESP, logic level converter, and panel match.


![IDS X-Series Serial Header Pinout](readmeimages/panel_pinout.jpg)



![Wiring Example](readmeimages/wiring_example.jpg)

| ESP Pin (Configurable in `secrets.h`) | LLC (LV) | LLC (HV) | IDS Serial Signal | Photo Pin # / Wire Colour |
| :--- | :--- | :--- | :--- | :--- |
| `3.3V / Red` *(`LV` VREF only)* | `LV` | `HV` | `5V` Logic Reference | `#1 / Red` *(`HV` VREF only)* |
| — | — | — | *(Unused)* | `#2 / —` |
| `GND / Yellow` | `GND` | `GND` | `GND` Common Ground | `#3 / Yellow` |
| `toPanelPin / Blue` | `LV1` | `HV1` | `RX` *(Panel In)* | `#4 / Blue` |
| `fromPanelPin / Purple` | `LV2` | `HV2` | `TX` *(Panel Out)* | `#5 / Purple` |




> **Notes:**
> * **Power & `LV` Reference:** Even though `LV` (`3.3V`) may weakly back-feed enough current through the LLC's pull-up resistors to light the ESP's power LED when unplugged, **the ESP must always be powered by its own dedicated external supply**.
> * **Decoupling Capacitor:** Placing a `≥ 47 µF` electrolytic capacitor across `3.3V` and `GND` near the ESP (as shown in the wiring example) helps absorb Wi-Fi transmit current spikes and prevent brownouts.
> * **Wire Colour:** `GND` is shown as **Yellow** in the reference photo to match the original IDS HYYP harness wire colour for consistency during testing.




---

## Compiling for Your Board
Before compiling, ensure all three project files (`hass_ids_local.ino`, `board_compat.h`, and `secrets.h`) are in the same sketch folder (`hass_ids_local/`).

* **Board Package & Dependencies:** Install the ESP8266 or ESP32 board core along with the required external libraries (**`PubSubClient`**) in your Arduino IDE or PlatformIO environment—board-specific toolchain setup is not covered in this guide, so refer to your board's documentation.
* **Serial Port Pin Mapping:** Confirm your board's available UART/GPIO pins and set `fromPanelPin` and `toPanelPin` in `secrets.h` accordingly (`board_compat.h` abstracts `SoftwareSerial` on ESP8266 vs. hardware UART on ESP32).

---

## Configuration (`secrets.h`)
0. See `secrets.h.example` for details 
1. Copy/Rename `secrets.h.example` to `secrets.h`.
2. Fill in your network, MQTT, Home Assistant, and panel settings:
   * **Wi-Fi & OTA:** `wifi_ssid`, `wifi_password`, and an optional `otaPassword` to protect over-the-air firmware updates (leave `""` to disable OTA password authentication).
   * **Static IP (Optional):** `WIFI_STATIC_IP`, `WIFI_GATEWAY`, `WIFI_SUBNET` and `WIFI_DNS`. Leave `WIFI_STATIC_IP` empty (`""`), or leave the settings out, to use DHCP. Pick an address your router will not give to another device.
   * **Panel Serial Code & Alarm PIN:** `panelSerialCode` (must match the 6-digit code programmed in **Installer Location 196**) and `armPin` (your user PIN for arming, disarming, bypassing, and PGM control).
   * **MQTT Broker:** `mqtt_server`, `mqtt_port`, `mqtt_user`, and `mqtt_password`.
   * **Home Assistant Device Naming:** `hass_node_id_suffix` (unique entity/device ID suffix, e.g., `"alarm"`) and `hass_friendly_name_suffix` (display name suffix, e.g., `"home"` → `ids_local_home`).
   * **PGM Outputs (Optional):** Comma-separated `"number:Name"` or `"number:Name:latch"` list in `userPgmOutputs` (e.g., `"4:Outside Light:latch, 5:Garage:pulse"`). Leave `""` if unused.
   * **Time & Timezone (NTP):** `ntpServerName` (e.g., `"0.za.pool.ntp.org"`) and `posixTimezone` (e.g., `"SAST-2"`), used to keep the alarm panel's internal clock synchronized.
   * **Serial Pins:** `fromPanelPin` and `toPanelPin` matching your ESP8266/ESP32 wiring to the logic level converter.


---

## Home Assistant Setup
* Ensure the **MQTT integration** is active in Home Assistant with Auto-Discovery enabled (`homeassistant` prefix).
* On boot, the device automatically registers all active partitions, zones, PGMs, and diagnostic sensors under a single device.
* **Entity Naming:** Zone names are read directly from the alarm panel's memory. Zones that belong to a partition but have no name stored on the panel appear as `Zone <n>`. However, the IDS X-Series panel does not store custom Partition or Stay Profile names (those were stored in the HYYP cloud), so they register with generic names (`Partition 1`, `Stay Profile 1`, etc.). You can rename them directly in Home Assistant, use custom dashboard cards, or map friendly names in Jinja templates for notifications.
* **Renaming Zones:** Each zone has a `Zone <n> Name` text box on the device page that writes the name into the panel's own memory (up to 12 plain characters, only while disarmed). The firmware reads the name back to confirm it. LCD keypads may need the new names sent to them: hold `*`, then `[Master Code]` `*` `30` `*` `0` `*`.
* **Example Dashboard (Optional):** [`examples/dashboard.yaml`](examples/dashboard.yaml) has arm, disarm, bypass, status and zone rename controls using built-in cards only. Setup steps are at the top of the file.
* If you later rename zones or update Stay Profiles on your alarm keypad, press the **Resync Entity Names** button on the device page to re-read the panel's configuration and update Home Assistant without rebooting the ESP, or reboot your ESP for the same effect.


---

## Telnet Diagnostics (Optional — Disabled by Default)
The firmware includes a compile-time `#define DEBUG_MODE` switch at the top of `hass_ids_local.ino` that completely compiles out the Telnet server and debug logging when commented out. **Running with `DEBUG_MODE` disabled is the recommended operating mode for daily use**—only enable it for testing or troubleshooting, as Telnet exposes unauthenticated plain-text control and diagnostics on port `23`.

When `DEBUG_MODE` is enabled, connect via Telnet on port `23` for live bus logs and diagnostics:
* `help` — List available commands
* `status` / `zones` / `partitions` / `profiles` — View cached panel state
* `arm <1..8>` / `stay <1..8> [1..4]` / `disarm <1..8>` — Partition control
* `bypass <1..64>` / `unbypass <1..64>` — Zone bypass control
* `pgm <1..16> <on|off|pulse>` — PGM output control
* `resync` — Re-poll panel EEPROM and republish Home Assistant discovery
* `quiet` / `verbose` — Toggle raw bus hex output
* `mem` — View heap, fragmentation, and stack high-water marks

---


## Help
- If you need help or found bugs, please make use of the github discussions or bug report features. I may assist if time permits.
[HASS IDS Local Repo](https://github.com/hawky358/hass_ids_local)

---

## Requests
- If you want to request a feature or if you want to add to the repo, please open an issue or discussion first before doing a pull request so we can discuss the plan beforehand.
- By submitting a contribution, you agree it is licensed under this project's license and that you grant the maintainer the right to relicense it, including under commercial terms.

---

## License
Licensed under the [PolyForm Noncommercial License 1.0.0](LICENSE.md): free for personal, hobby, educational and other noncommercial use.
This license applies to all versions of this project, including earlier commits and tags.

Commercial use requires a separate license. That includes selling devices pre-flashed with this firmware (or modified versions), bundling it into kits, paid installation or integration services, and use as part of a business.

This summary is for convenience. If it differs from the LICENSE, the LICENSE governs.
For commercial licensing, contact: [hasslocal-licensing@hawkweb.net](mailto:hasslocal-licensing@hawkweb.net), or open a [GitHub discussion](https://github.com/hawky358/hass_ids_local/discussions).

---

## Disclaimer
- **No warranty, no liability.** This software is provided "as is" under the terms of the [LICENSE](LICENSE.md). As far as the law allows, I am not liable for any loss or damage arising from its use, including burglary, theft, fire, injury, failure or delay of an alarm, false alarms, panel lockout, or damage to your alarm panel, network, or other hardware.
- **Not a certified security product.** This is a hobby project and no substitute for professional monitoring. Replacing the HYYP module or modifying your system may void your warranty, monitoring contract, or insurance. Check before you do it.
- **You are responsible for your installation.** That covers wiring, panel programming, and the security of your network, MQTT broker and any debug features. Test all alarm functions thoroughly after installation and after every update.
- **Not affiliated with IDS.** IDS, X-Series and HYYP are trademarks of their respective owners, used only to describe compatibility. IDS cannot assist with troubleshooting this project.
- **Support is best-effort** and comes with no obligation.
