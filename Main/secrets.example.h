/*
 * SETUP INSTRUCTIONS:
 * 1. Rename or copy this file to "secrets.h" in the same directory.
 * 2. Replace the placeholder values below with your actual credentials.
 * 3. Do not commit "secrets.h" to Git if you are modifying this (it is already excluded via .gitignore).
 */
#pragma once

constexpr char wifi_ssid[]      = "<YOUR SSID HERE>";
constexpr char wifi_password[]  = "<YOUR WIFI PASSWORD HERE>";
constexpr char armPin[]         = "<YOUR PIN HERE>";

constexpr bool mqttEnabled      = true;
constexpr char mqtt_server[]    = "192.168.0.x";
constexpr uint16_t mqtt_port    = 1883;
constexpr char mqtt_user[]      = "your_mqtt_username";
constexpr char mqtt_password[]  = "your_mqtt_password";

constexpr char ntpServerName[]  = "0.za.pool.ntp.org"; 
constexpr char posixTimezone[]  = "SAST-2";