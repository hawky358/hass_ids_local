/*
 * SETUP INSTRUCTIONS:
 * 1. Copy or rename this file to "secrets.h" in the same directory.
 * 2. Replace the placeholder values below with your actual credentials and pins.
 * 3. Do not commit "secrets.h" to Git (it is already excluded via .gitignore).
 */
#pragma once
#include <Arduino.h>

// --- Wi-Fi & Alarm PIN ---
constexpr char wifi_ssid[]     = "<YOUR_WIFI_SSID>";
constexpr char wifi_password[] = "<YOUR_WIFI_PASSWORD>";
constexpr char armPin[]        = "<YOUR_ALARM_PIN>";
constexpr char panelSerialCode[] = "123456"; // Must match the 6-digit code programmed in Installer Location 196

// --- MQTT Broker ---
constexpr bool     mqttEnabled   = true;
constexpr char     mqtt_server[] = "192.168.0.x";
constexpr uint16_t mqtt_port     = 1883;
constexpr char     mqtt_user[]   = "<YOUR_MQTT_USERNAME>";
constexpr char     mqtt_password[] = "<YOUR_MQTT_PASSWORD>";

// --- Home Assistant Naming ---
// Unique backend node ID suffix (defaults to "alarm"). Change only if running multiple panels on one HA instance.
constexpr char hass_node_id_suffix[]       = "alarm";
// Friendly device name suffix shown in Home Assistant (e.g., "home" -> "ids_local_home").
constexpr char hass_friendly_name_suffix[] = "home";

// --- PGM Outputs (Optional) ---
// Comma-separated list of PGMs to expose in Home Assistant.
// Format: "number:Name" (defaults to Pulse) or "number:Name:latch"
// Leave empty ("") if you do not use any PGM outputs.
constexpr char userPgmOutputs[] = "4:Outside Light:latch, 5:Garage:pulse";

// --- Time & Timezone (NTP) ---
constexpr char ntpServerName[] = "0.za.pool.ntp.org";
constexpr char posixTimezone[] = "SAST-2";

// --- Panel Serial UART Pins (via 3.3V <-> 5V Logic Level Converter) ---
// ESP8266 example: D4 (RX) / D3 (TX) | ESP32 example: 16 (RX2) / 17 (TX2)
constexpr int toPanelPin   = D3; // Outgoing data to panel RX (Blue wire) - 4th Pin
constexpr int fromPanelPin = D4; // Incoming data from panel TX (Purple wire) - 5th Pin

