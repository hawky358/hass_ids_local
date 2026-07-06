#include <ESP8266WiFi.h>
#include <ESP8266mDNS.h>
#include <WiFiUdp.h>
#include <ArduinoOTA.h>
#include <SoftwareSerial.h>

// --- CONFIGURATION ---
const char* ssid     = "Hawk network";
const char* password = "hawk-net";
const char* otaName  = "IDS-Network-Spy";
const int networkPort = 23;

// --- THE CORRECTED HARDWARE LABELS ---
const int spyPanelTX = D4; // Label D4 is eavesdropping on the PANEL talking (Purple Line)
const int spyPanelRX = D3; // Label D3 is eavesdropping on the HYYP talking (Blue Line)



WiFiServer server(networkPort);
WiFiClient client;

// Initialize SoftwareSerial instances for fixed 19200 operation
SoftwareSerial panelSerial;
SoftwareSerial hyypSerial;

// Variables to handle horizontal packet reconstruction dynamically
String panelLine = "";
String hyypLine = "";
unsigned long lastPanelByteTime = 0;
unsigned long lastHyypByteTime = 0;
const unsigned long packetTimeoutMs = 25; // 5ms silence ends a packet

void setup() {
  pinMode(spyPanelTX, INPUT);
  pinMode(spyPanelRX, INPUT);


  Serial.begin(19200); // Initialize hardware serial speed
  Serial.swap();       // Instantly moves the RX/TX hardware lines to D7 and D8!
  


  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) { delay(500); }

  server.begin();
  ArduinoOTA.setHostname(otaName);
  ArduinoOTA.begin();


  panelSerial.begin(19200, SWSERIAL_8N1, spyPanelTX, -1, false, 256);
  hyypSerial.begin(19200, SWSERIAL_8N1, spyPanelRX, -1, false, 256);
}

void loop() {
  ArduinoOTA.handle();

  // Handle incoming terminal connection
  if (server.hasClient()) {
    if (!client || !client.connected()) {
      if (client) client.stop();
      client = server.available();
      client.println("\r\n=============================================");
      client.println("--- IDS x64 Dedicated 19200 Baud Traffic Spy ---");
      client.println("=============================================\n");
    } else {
      server.available().stop();
    }
  }

  unsigned long now = millis();

  // --- 1. PROCESS PANEL STREAM (TX) ---
  if (panelSerial.available()) {
    byte b = panelSerial.read();
    lastPanelByteTime = now;
    
    if (panelLine == "") {
      panelLine = "             [PANEL]: ";
    }
    
    if (b < 0x10) panelLine += "0";
    panelLine += String(b, HEX) + " ";
    panelLine.toUpperCase();
  }

  // Flush Panel line out if the transmission pauses
  if (panelLine != "" && (now - lastPanelByteTime > packetTimeoutMs)) {
    if (client && client.connected()) {
      client.print(panelLine + "\r\n");
    }
    panelLine = ""; 
  }

  // --- 2. PROCESS HYYP STREAM (RX) ---
  if (hyypSerial.available()) {
    byte b = hyypSerial.read();
    lastHyypByteTime = now;
    
    if (hyypLine == "") {
      hyypLine = "[HYYP]: ";
    }
    
    if (b < 0x10) hyypLine += "0";
    hyypLine += String(b, HEX) + " ";
    hyypLine.toUpperCase();
  }

  // Flush HYYP line out if the transmission pauses
  if (hyypLine != "" && (now - lastHyypByteTime > packetTimeoutMs)) {
    if (client && client.connected()) {
      client.print(hyypLine + "\r\n");
    }
    hyypLine = "";
  }
}
