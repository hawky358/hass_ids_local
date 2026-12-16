/*
 * SETUP INSTRUCTIONS:
 * 1. Rename or copy this file to "secrets.h" in the same directory.
 * 2. Replace the placeholder values below with your actual credentials.
 * 3. Do not commit "secrets.h" to Git if you are modifying this (it is already excluded via .gitignore).
 */
#pragma once
#include <Arduino.h>

constexpr char wifi_ssid[]      = "<YOUR SSID HERE>";
constexpr char wifi_password[]  = "<YOUR WIFI PASSWORD HERE>";
constexpr char armPin[]         = "<YOUR PIN HERE>";

constexpr bool mqttEnabled      = true;
constexpr char mqtt_server[]    = "192.168.0.x";
constexpr uint16_t mqtt_port    = 1883;
constexpr char mqtt_user[]      = "your_mqtt_username";
constexpr char mqtt_password[]  = "your_mqtt_password";

constexpr char hass_node_id_suffix[] = "alarm";     //This is a suffix which will be added to create a unique ID in HASS. 
                                                    //The default is fine, but you can change this if you for example have multiple of these local HYYP 
                                                    // This is not the friendly name, but the unique ID HASS uses in the back end.
                                                     // running on multiple Panels feeding the same HASS. This will prevent conflicts
                                                     
constexpr char hass_friendly_name_suffix[] = "home";          // This is the suffix to the friendly name that you'll see for example ids_local_home


// Optional: Comma-separated list of PGMs to expose in Home Assistant
// Format: "number:Name" (defaults to Pulse) or "number:Name:latch"
// Leave empty ("") if you do not use any PGM outputs.
constexpr const char userPgmOutputs[] = "4:Outside Light:latch, 5:Garage:pulse";


constexpr char ntpServerName[]  = "0.za.pool.ntp.org"; 
constexpr char posixTimezone[]  = "SAST-2";


const int fromPanelPin = D4; // Incoming comms from the panel (Purple Line)
const int toPanelPin   = D3; // Outgoing comms to the panel (Blue Line)

  // Default ESP32 UART2 pins (GPIO16 = RX2, GPIO17 = TX2) — override in secrets.h if desired