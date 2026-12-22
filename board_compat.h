// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Copyright (c) 2026 hawky358 (https://github.com/hawky358)
// Commercial licensing: see README

#pragma once
#if defined(ESP8266)
  #include <ESP8266WiFi.h>
  #include <SoftwareSerial.h>

  SoftwareSerial panelSoftSerial;
  Stream& panelBusSerial = panelSoftSerial;

  inline void compatInitPanelSerial(uint32_t baud = 19200) {
    panelSoftSerial.begin(baud, SWSERIAL_8N1, fromPanelPin, toPanelPin, false, 256);
  }

  inline const char* compatGetChipName() {
    return "ESP8266";
  }

  inline void compatDisableWiFiSleep() {
    WiFi.setSleepMode(WiFiSleepType::WIFI_NONE_SLEEP);
  }

  inline void compatSetWiFiHostname(const char* name) { WiFi.hostname(name); }

#elif defined(ESP32)
  #include <WiFi.h>

  Stream& panelBusSerial = Serial1;

  inline void compatInitPanelSerial(uint32_t baud = 19200) {
    Serial1.setRxBufferSize(256);
    Serial1.begin(baud, SERIAL_8N1, fromPanelPin, toPanelPin);
  }


  inline const char* compatGetChipName() {
    return "ESP32";
  }

  inline void compatDisableWiFiSleep() {
    WiFi.setSleep(false);
  }

  inline void compatSetWiFiHostname(const char* name) { WiFi.setHostname(name); }

#else
  #error "Unsupported board! Please compile for ESP8266 or ESP32."
#endif



// ============================================================================
// 2. Unified Telnet Client Accept
// ============================================================================
inline WiFiClient compatAcceptTelnetClient(WiFiServer& server) {
#if defined(ESP8266)
  return server.available();
#elif defined(ESP32)
  return server.accept();
#endif
}

//mem

struct CompatMemoryStats {
  uint32_t freeHeap;
  uint32_t maxBlock;
  uint8_t  fragPct;
  uint32_t freeStack;
  uint32_t totalStack;
  uint8_t  heapUsedPct;
  uint8_t  stackUsedPct;
};

inline CompatMemoryStats compatGetMemoryStats() {
  CompatMemoryStats stats = {};

#if defined(ESP8266)
  stats.freeHeap   = ESP.getFreeHeap();
  stats.maxBlock   = ESP.getMaxFreeBlockSize();
  stats.fragPct    = ESP.getHeapFragmentation();
  stats.freeStack  = ESP.getFreeContStack();
  stats.totalStack = 4096;

  constexpr uint32_t approxTotalHeap = 49152; // ~48 KB
  stats.heapUsedPct = (stats.freeHeap < approxTotalHeap)
                        ? (((approxTotalHeap - stats.freeHeap) * 100) / approxTotalHeap)
                        : 0;

#elif defined(ESP32)
  stats.freeHeap   = ESP.getFreeHeap();
  stats.maxBlock   = ESP.getMaxAllocHeap();
  stats.fragPct    = (stats.freeHeap > 0)
                        ? (100 - ((stats.maxBlock * 100) / stats.freeHeap))
                        : 0;
  stats.freeStack  = uxTaskGetStackHighWaterMark(NULL) * sizeof(StackType_t);
  stats.totalStack = CONFIG_ARDUINO_LOOP_STACK_SIZE;

  uint32_t totalHeap = ESP.getHeapSize();
  stats.heapUsedPct  = (totalHeap > 0 && stats.freeHeap < totalHeap)
                         ? (((totalHeap - stats.freeHeap) * 100) / totalHeap)
                         : 0;
#endif

  stats.stackUsedPct = (stats.totalStack > 0 && stats.freeStack < stats.totalStack)
                         ? (((stats.totalStack - stats.freeStack) * 100) / stats.totalStack)
                         : 0;
  return stats;
}
