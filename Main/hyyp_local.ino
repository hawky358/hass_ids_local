#include <Arduino.h>
#include <NTPClient.h> 
#include <ESP8266WiFi.h>
#include <ESP8266mDNS.h>
#include <WiFiUdp.h>
#include <ArduinoOTA.h>
#include <SoftwareSerial.h>
#include <PubSubClient.h> 
#include <sys/time.h>
#include <ArduinoJson.h>

void toPanelSendData(byte* txBuffer, int finalFrameSize = -1);



/// convert Strings to char arrays and use strlcpy and snprintf, strcmp, etc. which will help with stack overflows and heap fragementation. Review all the code to see where I can implement this
/// consider using scratchpad variable like char scratchpad[256]; for temporary storage of strings where possible. Alternatively these can be created in the function since they are destroyed cleanly when the function exits////
/// just check whether they need to be used outside the function
/// 
/// Instead of having a function which returns a String, rather create a buffer in the calling function and you pass that buffer to the function which edits it in place///
/// e./g. void buildPartitionStatusJson(const byte* incomingBuffer, char* outputBuffer, size_t bufferSize) {
/// and call like:
/// char jsonPayload[64]; 
/// buildPartitionStatusJson(serialBuffer, jsonPayload, sizeof(jsonPayload));


/// look at replacing all const with constexpr (This is a minor memory saving and can be done much later, the important thing is to avoid String. And instead use char with direct memory allocation and copying etc.)
/// make sure that char needs to be []


// --- CONFIGURATION ---
constexpr char ssid[] = "Hawk network";
constexpr char password[] = "hawk-net";
constexpr char otaName[] = "IDS-Network-Spy";
constexpr uint16_t telnetPort = 23;

// MQTT Broker Configuration Settings
constexpr char mqtt_server[] = "19200_HA_BROKER_IP"; 
constexpr uint16_t mqtt_port = 1883;                 
constexpr char mqtt_user[] = "your_mqtt_username";
constexpr char mqtt_password[] = "your_mqtt_password";


// Target MQTT Publish Topics
constexpr char topic_alarm_state[] = "ids/alarm/alarm_status";
constexpr char topic_alarm_event[] = "ids/alarm/alarm_event";


// Maximum expected packet size configuration for the alarm bus

constexpr char ntpServerName[] = "192.168.0.254"; 


constexpr byte HARDWARE_AUTH_KEY[] = {0x05, 0x03, 0x05, 0x02, 0x04, 0x01};






WiFiClient espClient;           
PubSubClient mqttClient(espClient); 
WiFiServer telnetServer(telnetPort); // Instantiates the server container listening on Port 23
WiFiClient telnetClient;     // Active client instance renamed to match your new standard!


// ====================================================================
// 1. STRUCTS & ENUMS (Always Top Priority)
// ====================================================================
struct PanelDateTime {
  int year;
  int month;
  int day;
  int minute;
  bool isValid;
};


struct PanelDiscoveryInfo {
  int sequenceNumber;
  int dataLength;
  String modelProfileCode;
};


struct PanelDirectoryPage {
  int pageIndex;
  int sequenceNumber;
  int rawLength;
  byte payloadBytes[8];
  String hexVisualization;
};


enum PanelResponseType {
  PANEL_RESP_INVALID_OR_CORRUPT,
  PANEL_RESP_UNKNOWN_TYPE,
  PANEL_RESP_PANEL_FOUND,         // 44 69 response
  PANEL_RESP_STATUS_NORMAL,       // 44 4C 00 response
  PANEL_RESP_STATUS_ALERT_EVENT,  // 44 4C with zone flags
  PANEL_RESP_NO_EVENTS_PENDING,   // 4E 05 response
  PANEL_RESP_TIME_DATA_RECEIVED,  // 44 64 response
  PANEL_RESP_ZONE_STATUS_RECEIVED,// 53 55 response (SU)
  PANEL_RESP_PARTITION_STATUS_RECEIVED,// 53 50 response 
  PANEL_RESP_SETTINGS_DATA_RECEIVED, // 44 73 response
  PANEL_RESP_DIRECTORY_DATA_RECEIVED, // 44 70 response
  PANEL_RESP_ZONE_TEXT_RECEIVED,  // 44 5A response
  PANEL_RESP_AUTH_SUCCESS,        // 41 01 response
  PANEL_RESP_AUTH_REJECTED,       // 41 [other] response
  PANEL_RESP_STATUS_MALFORMED,
  PANEL_RESP_LOG_ACK_SUCCESS,
  PANEL_RESP_UNKNOWN_REJECTION,
};



struct ParsedAlarmEvent {
  int actionModifier;
  int rawPartitionByte;
  int partitionId;
  int stayProfileNum;
  int familyAnchor;
  int parameter;
  String partitionName;
  String familyName;
  String actionName;
  String fullSummary;
};




enum SystemState {
  STATE_BOOT_DISCOVERY,
  STATE_INITIAL_AUTH,
  STATE_SYNC_DIRECTORY,     // This is the 'Dp' phase (Pages 0-7)
  STATE_SYNC_SETTINGS,      // NEW: This is the 'Ds' phase (Pages 0-3)
  STATE_SYNC_ZONES,         // Future zone sync phase
  STATE_RUNNING_HEARTBEAT,
  STATE_SESSION_TEARDOWN,
  STATE_ACK_LOG,
  STATE_AUTH_FAILED,
  STATE_NEED_AUTH,
  STATE_DEBUG_MODE,
};




// ====================================================================
// 2. GLOBAL VARIABLES & CONFIGURATION
// ====================================================================

const int fromPanelPin = D4; // Incoming comms from the panel (Purple Line)
const int toPanelPin   = D3; // Outgoing comms to the panel (Blue Line)
constexpr int PANEL_RX_BUFFER_SIZE = 64;
constexpr int PANEL_TX_BUFFER_SIZE = 64;

const unsigned long TRANSMIT_QUEUE_TIMEOUT = 40;
const unsigned long AUTH_TIMEOUT = 200;
byte rxBuffer[PANEL_RX_BUFFER_SIZE];
int rxIndex = 0;

// Global Sequence Tracking Variables
byte globalHyypSequence = 0x00;     // Counter loops continuously from 0x00 to 0x0F
bool sendDeviceReadyNext = false;   // Alternates between Data Link (false) and Device Ready (true)
// Global Panel Tracking Variables
byte globalPanelSequence = 0x00;    // Stores the last verified Sequence ID sent by the panel
bool isPanelSynchronized = false;   // Flags if the panel's index matches our math loop rule
bool waitingForPanelResponse = false; 
const unsigned long discoveryIntervalMs = 2000; // Poll aggressively during boot
unsigned long lastPacketSentTime = 0;

// Global system state tracking variable (starts instantly in Discovery mode)
SystemState currentSystemState = STATE_BOOT_DISCOVERY;


// Increase speed of inquiries during boot discovery (e.g., every 250ms)

byte syncBlockPageIndex = 0x00;        // Tracks active page index (0x00 to 0x07)
bool directoryPageSyncComplete = false; // Explicitly tracks Dp page loop completion
bool settingsPageSyncComplete = false; // Explicitly tracks Ds page loop completion

bool zoneSyncNeedsAuthNext = true; // Tracks the alternating toggle (true = Auth, false = Request)
bool zonePageSyncComplete  = false; // Explicitly tracks DZ zone text loop completion



// Global timing anchor variable to keep track of when we last polled the panel clock
unsigned long lastPanelClockCheckTime = 0;
const unsigned long panelClockCheckIntervalMs = 60000; // 60,000ms = Exactly 1 minute



// State Flag: Has the ESP successfully fetched internet time at least once since boot?
bool localClockHasFirstSync = false; 

// Timing trackers for our background sync schedules
unsigned long lastNtpAttemptTime = 0;
unsigned long ntpIntervalMs = 60000; // Starts at 60 seconds (retry interval)

// SoftwareSerial Instance
// NOTE: Since your ESP is the master, we only need ONE SoftwareSerial instance 
// configured to handle RX on fromPanelPin and TX on toPanelPin!
SoftwareSerial panelBusSerial;

// Non-blocking serial packet accumulator buffers
unsigned long lastByteReceivedTime = 0;
const unsigned long packetTimeoutMs = 5; // 5ms silence marks the end of a transmission

// Heartbeat interval timing variables
unsigned long lastHeartbeatTime = 0;
const unsigned long heartbeatIntervalMs = 1000; // Drive bus check every 1 second
const unsigned long lockTimeoutMs = 100;
// --- NTP SERVER CONFIGURATION ---
// Standard South African geographic pool server for fast, low-latency network sync


// Create the background network listeners required by the library
WiFiUDP ntpUDP;
NTPClient timeClient(ntpUDP, ntpServerName);





void setup() {
  initHardwarePins();
  initWiFiNetwork();
  initOTAService();
  initTelnetServer();
  initTimeSyncService();
  initPanelBusSerial();
}




void loop() {
  ArduinoOTA.handle();
  unsigned long now = millis();
  utilSynchroniseClock();
  panelEngineMaintainInterlock(now);
  utilMaintainTelnetServer();
  panelEngineCheckInboundTraffic(now);
  fromTelnetProcessCommands();


  // static unsigned long lastLoopPrint = 0;
  // if (now - lastLoopPrint >= 2000) {
  //   lastLoopPrint = now;
    
  //   // Print the raw numeric state and your critical transmission gate flag
  //   String stateReport = "DIAG: Loop Active | current_state = " + String(currentSystemState);
  //   stateReport += " | waitingForPanelResponse = " + String(waitingForPanelResponse ? "TRUE" : "FALSE");
    
  //   toTelnetClientSendLog(stateReport);
  // }




  // --- PHASE 2: OUTBOUND STATE MANAGER ENGINE ---
  panelEngineStateMachine(now);
}

/**
 * Processes incoming user strings received from the network terminal client.
 */
void fromTelnetProcessCommands() {
  // Guard Gate: Exit early if the network buffer holds no streaming character data
  if (!telnetClient || !telnetClient.available()) {
    return;
  }

  String terminalInput = telnetClient.readStringUntil('\n');
  terminalInput.trim();

  // Command routing gate array
  if (terminalInput == "sync_time") {
    toTelnetClientSendLog("fromTELNET: Received command 'sync_time'. Dispatching time sync frame.");
    toPanelSendTimeUpdate();
    return;
  }
  if (terminalInput == "send_auth") {
    toTelnetClientSendLog("fromTELNET: Sending AUTH");
    toPanelSendAuthChallenge();
    return;
  }

  if (terminalInput == "debug_on") {
    toTelnetClientSendLog("fromTELNET: Debugging Enabled.");
    currentSystemState = STATE_DEBUG_MODE;
    return;
  }

  if (terminalInput == "debug_off") {
    toTelnetClientSendLog("fromTELNET: Debugging Disabled.");
    currentSystemState = STATE_RUNNING_HEARTBEAT;
    return;
  }

  if (terminalInput.startsWith("send_packet ")) {
    // Slice out everything following the "send_packet " command word string index
    String hexPayload = terminalInput.substring(12);
    toTelnetClientSendLog("fromTELNET: Forwarding raw payload to bus injection processor...");
    toPanelSendRawPacket(hexPayload);
    return;
  }  


  if (terminalInput == "bypass_1") {
    // Slice out everything following the "send_packet " command word string index
    String hexPayload = terminalInput.substring(12);
    toTelnetClientSendLog("Bypassing 1");
    toPanelSendBypassCommand(1, true, "3580");
    return;
  }

  if (terminalInput == "arm_1") {
    // Slice out everything following the "send_packet " command word string index
    String hexPayload = terminalInput.substring(12);
    toTelnetClientSendLog("Arming");
    toPanelSendArmCommand(1, true, 0, "3580");

    return;
  }  

  if (terminalInput == "disarm_1") {
    // Slice out everything following the "send_packet " command word string index
    String hexPayload = terminalInput.substring(12);
    toTelnetClientSendLog("Disarming");
    toPanelSendArmCommand(1, false, 0, "3580");
    return;
  }  

}



/**
 * Configures raw CPU debug lines and physical hardware I/O pins.
 */
void initHardwarePins() {
  pinMode(fromPanelPin, INPUT);
  pinMode(toPanelPin, OUTPUT);
}

/**
 * Boots the WiFi client in station mode and blocks until connected.
 */
void initWiFiNetwork() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) { 
    delay(500); 
  }
}

/**
 * Provisions the network Over-The-Air local flashing daemon.
 */
void initOTAService() {
  ArduinoOTA.setHostname(otaName);
  ArduinoOTA.begin();
}

/**
 * Boots the interactive live diagnostic terminal interface.
 */
void initTelnetServer() {
  telnetServer.begin();
  telnetServer.setNoDelay(true); // Disable Nagle's algorithm for instant streaming response
}

/**
 * Initializes the software serial instance as a complete bidirectional hardware pipe.
 */
void initPanelBusSerial() {
  panelBusSerial.begin(19200, SWSERIAL_8N1, fromPanelPin, toPanelPin, false, 256);
}





void initTimeSyncService() {
  
  setenv("TZ", "SAST-2", 1); 
  tzset();
  timeClient.begin();

}

void utilMaintainTelnetServer() {
  // 1. Guard Gate: Only run if a new client is actively knocking on the network door
  if (!telnetServer.hasClient()) {
    return;
  }

  // 2. SMART VERIFICATION GATE: 
  // Only stop the old session handle if it has actually disconnected or timed out!
  // If the old session is still alive and running happily, we ignore the intruder.
  if (telnetClient && !telnetClient.connected()) {
    telnetClient.stop();
  }
  
  // 3. Capture the fresh incoming client network socket handle completely in-place
  telnetClient = telnetServer.available();
  telnetClient.flush(); // Clear out the pipeline text buffers instantly

  // 4. Dispatch a clean welcome banner so you know your terminal session is active
  toTelnetClientSendLog("==================================================");
  toTelnetClientSendLog("  IDS x64 BUS BRIDGE - WEMOS NETWORK TERMINAL     ");
  toTelnetClientSendLog("==================================================");
}





void panelEngineCheckInboundTraffic(unsigned long now) {
  // 1. Asynchronously sweep bytes from the wire via the abstraction wall
  byte temporaryRxStorage[PANEL_RX_BUFFER_SIZE];
  int freshBytesCount = fromPanelReceiveData(temporaryRxStorage, PANEL_RX_BUFFER_SIZE);

  // 2. Accumulate fresh data into our persistent tracking cache if bytes landed
  for (int i = 0; i < freshBytesCount; i++) {
    if (rxIndex < PANEL_RX_BUFFER_SIZE) {
      rxBuffer[rxIndex] = temporaryRxStorage[i];
      rxIndex++;
    }
    lastByteReceivedTime = now; // Mark the exact microsecond the bus was last electrically active
  }
  
  // 3. Silent Line Timeout Check: Process data if the bus goes completely quiet for 5ms
  if (rxIndex > 0 && (now - lastByteReceivedTime > packetTimeoutMs)) {
    utilLogRawPacket("<-- fromPANEL: ", rxBuffer, rxIndex);
    fromPanelProcessPacket(rxBuffer, rxIndex);
    rxIndex = 0; // Wipe the pointer index clear immediately for the next hardware frame capture
  }
}






void panelEngineStateMachine(unsigned long now) {
  switch (currentSystemState) {
    case STATE_BOOT_DISCOVERY:
      panelEngineHandleDiscovery(now);
      break;

    case STATE_INITIAL_AUTH:
      // Outbound Auth Challenge routine driver handles this window
      toPanelSendAuthChallenge();
      break;

    case STATE_SYNC_DIRECTORY:
      // CORRECTED INITIALIZATION STEP: Drive the multi-page Dp directory sync
      panelEngineHandleDirectorySync();
      break;


    case STATE_SYNC_SETTINGS:
      // CORRECTED INITIALIZATION STEP: Drive the multi-page Ds settings sync (Pages 0-3)
      panelEngineHandleSettingsSync();
      break;

    case STATE_SYNC_ZONES:
      panelEngineHandleZoneSync();
      break;

    case STATE_RUNNING_HEARTBEAT:
      panelEngineUpdateTimeSyncSchedule();
      panelEngineHandleHeartbeat(now);
      break;

    case STATE_SESSION_TEARDOWN:
      panelEngineExecuteTeardown();
      break;
    
    case STATE_ACK_LOG:
      toPanelSendLogAck();
      break;
      
    case STATE_NEED_AUTH:
      
      break;

    case STATE_AUTH_FAILED:
      // Safety dead-end halting loop: Keep the transmitter completely frozen
      break;

    default:
      break;
  }
}





/**
 * Low-level hardware abstraction layer that sweeps the software serial line.
 * Pulls raw available bytes off the pins and loads them into a temporary storage matrix.
 * Returns the exact integer count of fresh bytes successfully retrieved.
 */
int fromPanelReceiveData(byte* temporaryBuffer, int maxBufferSize) {
  if (temporaryBuffer == NULL || maxBufferSize <= 0) {
    return 0;
  }

  int bytesReadCount = 0;

  // 1. Loop aggressively while fresh bytes are sitting unread inside the interrupt ring buffer
  while (panelBusSerial.available() > 0) {
    
    // 2. Buffer Overflow Protection Guard
    if (bytesReadCount >= maxBufferSize) {
      break; 
    }

    // 3. Yank a single byte out of the stream (-1 fallback checked automatically via native casts)
    int rawByteValue = panelBusSerial.read();
    if (rawByteValue != -1) {
      temporaryBuffer[bytesReadCount] = (byte)rawByteValue;
      bytesReadCount++;
    }
  }

  // 4. Return the exact total count of retrieved bytes back up to the accumulator loop
  return bytesReadCount;
}




/**
 * Automatically clears transactional bus lockups if a timeout window expires.
 * Prevents permanent deadlock tracking states during initialization sequences.
 */
void panelEngineMaintainInterlock(unsigned long now) {
  // If we aren't waiting for a panel reply, there is no lock to evaluate!
  if (!waitingForPanelResponse) return;

  // 🚨 DISCOVERY MODE SAFETIES: If the panel drops or hasn't booted yet, unlock every 2000ms
  if (currentSystemState == STATE_BOOT_DISCOVERY) {
    if (now - lastPacketSentTime >= discoveryIntervalMs) {
      // toTelnetClientSendLog("watchdog: Discovery lock timeout. Re-opening interlock gate...");
      waitingForPanelResponse = false;
      return;
    }
  } 
  // RUNNING MODE SAFETIES: If in running heartbeats, you can apply a tighter 1000ms window later

  if (now - lastPacketSentTime >= lockTimeoutMs) {
    // toTelnetClientSendLog("watchdog: Running state lock timeout. Clearing interlock...");
    waitingForPanelResponse = false;
  }

}






void panelEngineHandleZoneSync() {
  // 1. Safety Gate: Once all 64 zone text pages are finished (0x00 to 0x3F), advance the state machine
  if (zonePageSyncComplete) {
    currentSystemState = STATE_RUNNING_HEARTBEAT; // Boot sequence complete! Advance to steady-state heartbeats
    syncBlockPageIndex = 0x00;                    // Clear pointer index cleanly for standard runtime logs
    
    toTelnetClientSendLog("BOOT ENGINE: Zone Text Sync Complete (Pages 00-3F processed). Moving to STATE_RUNNING_HEARTBEAT!");
    return;
  }

  // 2. Interlock Lock Check: Freeze execution if we are still waiting for the panel to answer our previous question
  if (waitingForPanelResponse) return;

  // 3. Safe Execution Window: Multiplex based on our alternating sub-state flag
  if (zoneSyncNeedsAuthNext) {
    // RHYTHMIC TURN A: Fire the mandatory security challenge frame
    toPanelSendAuthChallenge();
    
    // Flip the flag so that once the panel acknowledges this auth, the next turn requests the data!
    zoneSyncNeedsAuthNext = false; 
  } 
  
  else {
    // RHYTHMIC TURN B: Fire the actual 'DZ' zone text name query frame
    toPanelRequestZonePage();
    
    // Flip the flag back so the next iteration is forced to re-authenticate first!
    zoneSyncNeedsAuthNext = true;


    
  }
}

/**
 * PLACEHOLDER STUB: Handles session teardown procedures.
 * TODO: Implement raw disconnect transmission sequences.
 */
void panelEngineExecuteTeardown() {
  // Safe 'pass' equivalent. This block executes absolutely nothing!
}


void panelEngineHandleDiscovery(unsigned long now) {
  // Check if our aggressive startup polling interval has lapsed
  if (now - lastHeartbeatTime >= discoveryIntervalMs) {
    lastHeartbeatTime = now;
    
    // Call your refactored, prefix-compliant outbound function
    toPanelSendDeviceInquiry();
  }
}



void toPanelSendDeviceInquiry() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  
  // Format the standard framed Device Inquiry 'Di' packet structure
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x52; // Request Format 'R'

  txBuffer[3] = 0x02; // Data Length (2 payload bytes follow)
  txBuffer[4] = 0x44; // 'D'
  txBuffer[5] = 0x69; // 'i'
  
  // 1. Pass pointer down to be modified completely in-place (Stays a void!)
  utilFinalisePacket(txBuffer);
  
  // 2. Fire it straight out! No manual size calculation required at this layer.
  toPanelSendData(txBuffer);

}


/**
 * Safely advances the global session tracker within its 4-bit protocol limits.
 * Call this step only when a transaction has cleared the physical hardware pipeline.
 */
void panelEngineAdvanceSequence() {
  globalHyypSequence = (globalHyypSequence + 1) & 0x0F;
}




void panelEngineHandleDirectorySync() {
  if (directoryPageSyncComplete) {
    currentSystemState = STATE_SYNC_SETTINGS; 
    syncBlockPageIndex = 0x00; // Reset pointer cleanly for the next sync phase
    
    toTelnetClientSendLog("BOOT ENGINE: Directory Profile Sync Complete (Pages 0-7 loaded). Moving to STATE_SYNC_SETTINGS.");
    return;
  }

  if (waitingForPanelResponse) return;

  // Fire our outbound request for the current page
  toPanelRequestDirectoryPage();
}




void panelEngineHandleSettingsSync() {
  if (settingsPageSyncComplete) {
    currentSystemState = STATE_SYNC_ZONES; 
    syncBlockPageIndex = 0x00; // Reset pointer cleanly for the next sync phase
    
    toTelnetClientSendLog("BOOT ENGINE: Settings Sync Complete (Pages 0-3 processed). Moving to STATE_SYNC_ZONES.");
    return;
  }

  if (waitingForPanelResponse) return;

  // Ask for the current settings page configuration
  toPanelRequestSettingsPage();
}





void panelEngineHandleHeartbeat(unsigned long now) {
  // Lock Check: Freeze transmission if we are still waiting for a response
  if (waitingForPanelResponse) return;

  // Clock Check: Maintain the stable 1-second background rhythm
  if (now - lastHeartbeatTime >= heartbeatIntervalMs) {
    lastHeartbeatTime = now;

    // Alternately dispatch the correct outbound query frame down the line
    if (!sendDeviceReadyNext) {
      toPanelSendDataLinkInitiation();   // Call DL sender function
      sendDeviceReadyNext = true;        // Toggle gate for the next cycle
    } else {
      toPanelSendDeviceReadyInitiation(); // Call DR sender function
      sendDeviceReadyNext = false;       // Toggle gate for the next cycle
    }
  }
}



void utilLogCurrentSystemTime() {
  time_t now = time(nullptr);
  struct tm* timeInfo = localtime(&now);

  // Buffer size 25 easily holds "YYYY-MM-DD HH:MM:SS"
  char timeBuffer[25];
  strftime(timeBuffer, sizeof(timeBuffer), "%Y-%m-%d %H:%M:%S", timeInfo);

  // Directly pipe it down to your network diagnostics terminal
  toTelnetClientSendLog(timeBuffer);


}


void toPanelSendDataLinkInitiation() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x52; // Request Format 'R'

  txBuffer[3] = 0x02; // Data Length
  txBuffer[4] = 0x44; // 'D'
  txBuffer[5] = 0x4C; // 'L'

  // 1. Pass pointer down to be modified completely in-place (Stays a void!)
  utilFinalisePacket(txBuffer);
  



  // 2. Fire it straight out! No manual size calculation required at this layer.
  toPanelSendData(txBuffer);


}

void toPanelSendDeviceReadyInitiation() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x52; // Request Format 'R'

  txBuffer[3] = 0x02; // Data Length
  txBuffer[4] = 0x44; // 'D'
  txBuffer[5] = 0x52; // 'R'

  // 1. Pass pointer down to be modified completely in-place (Stays a void!)
  utilFinalisePacket(txBuffer);
  
  // 2. Fire it straight out! No manual size calculation required at this layer.
  toPanelSendData(txBuffer);

  
}



void toPanelQueueAuthChallenge() {
  toTelnetClientSendLog("BOOT ENGINE: Auth Challenge Queued. Moving to STATE_NEED_AUTH.");
  panelEngineWaitForResponse();
  currentSystemState = STATE_NEED_AUTH;
  toPanelSendAuthChallenge();
  panelEngineWaitForAuth();
}





void toPanelSendAuthChallenge() {

  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  // 1. Pack the exact framed Security Challenge 'SC' header layout
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x43; // Command Group Format 'C' (Security Challenge)

  txBuffer[3] = 0x08; // Data Length (Exactly 8 payload data bytes follow)
  
  // 2. Insert the 'AS' Authentication Command Token 
  txBuffer[4] = 0x41; // 'A'
  txBuffer[5] = 0x53; // 'S'
  
  // 3. Inject the observed 6-byte cryptographic key payload array
  txBuffer[6] = HARDWARE_AUTH_KEY[0];
  txBuffer[7] = HARDWARE_AUTH_KEY[1];
  txBuffer[8] = HARDWARE_AUTH_KEY[2];
  txBuffer[9] = HARDWARE_AUTH_KEY[3];
  txBuffer[10] = HARDWARE_AUTH_KEY[4];
  txBuffer[11] = HARDWARE_AUTH_KEY[5];
  
  
  // 4. Attach mathematical checksum and trailing 0x64 markers
  // Pass the buffer and index of the last filled payload position (11)
  // 1. Pass pointer down to be modified completely in-place (Stays a void!)
  utilFinalisePacket(txBuffer);
  
  // 2. Fire it straight out! No manual size calculation required at this layer.
  toPanelSendData(txBuffer);
  
  // 6. Keep the sequence counter rolling for sequential tracking indexes
  
}




void toPanelRequestDirectoryPage() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  
  txBuffer[0] = 0x53; // 'S'
  txBuffer[1] = 0x52; // 'R'

  txBuffer[3] = 0x03; // Data Length (0x03 payload bytes: 'D', 'p', index)
  txBuffer[4] = 0x44; // 'D'
  txBuffer[5] = 0x70; // 'p'
  txBuffer[6] = syncBlockPageIndex; // Current block page target register
  
  // CORRECTED: Single parameter execution matching your actual code
  // 1. Pass pointer down to be modified completely in-place (Stays a void!)
  utilFinalisePacket(txBuffer);
  
  // 2. Fire it straight out! No manual size calculation required at this layer.
  toPanelSendData(txBuffer);
  
  
}



void toPanelRequestZonePage() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  
  // Format the standard framed Directory Zones 'DZ' packet structure
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x52; // Request Format 'R'

  txBuffer[3] = 0x03; // Data Length (0x03 payload bytes: 'D', 'Z', index)
  txBuffer[4] = 0x44; // Command Byte 1: 'D'
  txBuffer[5] = 0x5A; // Command Byte 2: 'Z' (0x5A)
  txBuffer[6] = syncBlockPageIndex; // Inject our current target zone index page
  
  // Seal the packet with a single-parameter finalize call
  // 1. Pass pointer down to be modified completely in-place (Stays a void!)
  utilFinalisePacket(txBuffer);
  
  // 2. Fire it straight out! No manual size calculation required at this layer.
  toPanelSendData(txBuffer);
  
  // Advance the rolling sequence counter safely
  
}



void toPanelRequestSettingsPage() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  
  // Format the standard framed Directory Settings 'Ds' packet structure
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x52; // Request Format 'R'

  txBuffer[3] = 0x03; // Data Length (0x03 payload bytes follow)
  txBuffer[4] = 0x44; // Command Byte 1: 'D'
  txBuffer[5] = 0x73; // Command Byte 2: 's'
  txBuffer[6] = syncBlockPageIndex; // Dynamically inject our current target block index page
  
  // Attach checksum and trailing markers using single-parameter syntax
  // 1. Pass pointer down to be modified completely in-place (Stays a void!)
  utilFinalisePacket(txBuffer);
  
  // 2. Fire it straight out! No manual size calculation required at this layer.
  toPanelSendData(txBuffer);
  
  // Increment the global sequence index counter
  
}







void toPanelSendData(byte* txBuffer, int finalFrameSize) {

  if (txBuffer == NULL) return;
  if (finalFrameSize < 0) {
    finalFrameSize = utilCalculateFrameSize(txBuffer);
  }
  if (finalFrameSize <= 0) return;
  panelEngineWaitForResponse();

  utilLogRawPacket("--> toPANEL: ", txBuffer, finalFrameSize);
  panelBusSerial.write(txBuffer, finalFrameSize);

  if (txBuffer[0] == 0x53) { 
    waitingForPanelResponse = true;
  }
  lastPacketSentTime = millis();
}

/**
 * Accepts a raw space-separated hex string, parses it into an explicit byte array,
 * and hands it over to the interlock transmission engine.
 */
void toPanelSendRawPacket(String hexString) {

  hexString.trim();
  if (hexString.length() == 0) return;

  byte rawTXBuffer[PANEL_TX_BUFFER_SIZE];
  int byteCount = 0;
  
  int spaceIndex = 0;
  while (hexString.length() > 0 && byteCount < PANEL_TX_BUFFER_SIZE) {
    spaceIndex = hexString.indexOf(' ');
    String byteString = "";
    
    if (spaceIndex == -1) {
      byteString = hexString; // Grab the final byte block
      hexString = "";
    } else {
      byteString = hexString.substring(0, spaceIndex);
      hexString = hexString.substring(spaceIndex + 1);
      hexString.trim();
    }
    
    rawTXBuffer[byteCount] = (byte)strtol(byteString.c_str(), NULL, 16);
    byteCount++;
  }
  if (byteCount > 0) {
    toPanelSendData(rawTXBuffer, byteCount);
  }
}






void panelEngineWaitForResponse() {
  unsigned long guardTimeout = millis();
  while (waitingForPanelResponse) {
    unsigned long now = millis();
    panelEngineCheckInboundTraffic(now); 
    if (now - guardTimeout > TRANSMIT_QUEUE_TIMEOUT) {
      break; 
    }
  }
}



 void fromPanelProcessPacket(const byte* buffer, int length) {
  // Decode the incoming response using our updated token parser
  PanelResponseType responseType = fromPanelDecodeResponse(buffer, length);
  
  switch (responseType) {
    case PANEL_RESP_PANEL_FOUND:
      if (currentSystemState == STATE_BOOT_DISCOVERY) {
        
        // 1. Pass the raw buffer through our new stateless data parser
        PanelDiscoveryInfo discoveryData = fromPanelParseDiscoveryResponse(buffer, length);
        
        // 2. Advance the state machine engine to the initialization handshake layer
        currentSystemState = STATE_INITIAL_AUTH;      
        // 4. Release our transmission lock flag so we can immediately talk back!
        waitingForPanelResponse = false; 
        
        // Prefix-compliant outbound network logs replace noisy macro blocks and double-writes
        toTelnetClientSendLog("fromPANEL: 18-byte 'Di' hardware profile packet ingested successfully!");
        toTelnetClientSendLog("fromPANEL: State promoted -> STATE_INITIAL_AUTH. Engine unlocked.");

      }
      break;
      
    case PANEL_RESP_STATUS_NORMAL:
      break;


    case PANEL_RESP_NO_EVENTS_PENDING:
      break;

    case PANEL_RESP_STATUS_ALERT_EVENT:
      if (currentSystemState == STATE_RUNNING_HEARTBEAT) {
        
        ParsedAlarmEvent currentEvent = fromPanelParseTelemetryEvent(buffer);    
        String jsonOutput = utilGenerateTelemetryJson(buffer, currentEvent);
        
 
        toTelnetClientSendLog("fromPANEL: [EVENT] " + currentEvent.fullSummary);
        toTelnetClientSendLog("JSON STREAM: " + jsonOutput);
        currentSystemState =  STATE_ACK_LOG;
        // 4. AUTOMATED BUS GATEWAY INTERLOCK RELEASE
        waitingForPanelResponse = false; 
      }
      break;


    case PANEL_RESP_ZONE_TEXT_RECEIVED:
      if (currentSystemState == STATE_SYNC_ZONES) {
        
        // 1. STATE ALIGNMENT CHECK: Extract the current active zone index page number
        int activeZoneIndex = syncBlockPageIndex;
        
        // 2. Parse the string payload out of indices 7 through 18 of the 22-byte buffer
        char textBuffer[13];
        for (int i = 0; i < 12; i++) {
          textBuffer[i] = (char)buffer[7 + i];
        }
        textBuffer[12] = '\0'; // Append null terminator safely
        String zoneLabel = String(textBuffer);
        zoneLabel.trim(); // Clean trailing spaces off the label
        
        // 3. Stream the parsed label directly out to your web client terminal
        toTelnetClientSendLog("fromPANEL: Zone " + String(activeZoneIndex) + " Label: \"" + zoneLabel + "\"");

        // TODO: Save 'zoneLabel' directly into your permanent array slot at location 'activeZoneIndex'

        // 4. Flat Sequential Advancement Ladder (Cycles from 0x00 up to 0x3F)
        if (syncBlockPageIndex < 0x3F) {
          syncBlockPageIndex++; // Step forward to request the next zone index page on the next loop turn
        } else {
          zonePageSyncComplete = true; // All 64 pages loaded, flag completion for the next manager turn
        }

        // 5. Release transmission lock flag to trigger the next outbound lane pass
        waitingForPanelResponse = false; 
      }
      break;


    case PANEL_RESP_SETTINGS_DATA_RECEIVED:
      if (currentSystemState == STATE_SYNC_SETTINGS) {
        
        // 1. STATE ALIGNMENT CHECK: Isolate the current active page index target
        int activeSettingsPage = syncBlockPageIndex;
        
        // 2. Loop through indices 6 to 13 to dump the raw 8-byte payload space
        char hexBuffer[32] = "";
        int charOffset = 0;
        for (int i = 0; i < 8; i++) {
          charOffset += sprintf(hexBuffer + charOffset, "%02X ", buffer[6 + i]);
        }
        
        // 3. Stream the raw byte configurations straight out to your web client terminal
        toTelnetClientSendLog("fromPANEL: Ingested Ds Page Index " + String(activeSettingsPage) + 
                                                  " | Payload Array: [ " + String(hexBuffer) + "]");

        // 4. Flat Sequential Advancement Ladder (Cycles from 0x00 up to 0x03)
        if (syncBlockPageIndex < 0x03) {
          syncBlockPageIndex++; // Step forward to request the next settings index page next turn
          toPanelSendAuthChallenge();
        } else {
          settingsPageSyncComplete = true; // All 4 pages loaded, flag completion for the next manager turn
        }

        // 5. Release transmission lock flag to trigger the next outbound lane pass
        waitingForPanelResponse = false; 
      }
      break;


    case PANEL_RESP_DIRECTORY_DATA_RECEIVED:
      if (currentSystemState == STATE_SYNC_DIRECTORY) {
        
        // 1. Execute the stateless data-stripping parser
        PanelDirectoryPage directoryData = fromPanelParseDirectoryPage(buffer, length, syncBlockPageIndex);
        
        // 2. Stream the flat database verification frame directly out to your web client terminal
        toTelnetClientSendLog("fromPANEL: Ingested Dp Page Index " + String(directoryData.pageIndex) + 
                                                  " | Payload Array: [ " + directoryData.hexVisualization + "]");

        // 3. Synchronous Page Advancement Ladder
        if (syncBlockPageIndex < 0x07) {
          syncBlockPageIndex++; // Step forward to request the next index configuration page
        } else {
          directoryPageSyncComplete = true; // Flag phase completion on the next manager pass
        }

        // 4. Release transmission lock flag to trigger the next outbound lane pass
        waitingForPanelResponse = false; 
      }
      break;



    case PANEL_RESP_TIME_DATA_RECEIVED:
      if (currentSystemState == STATE_RUNNING_HEARTBEAT) {
        PanelDateTime currentPanelTime = fromPanelParseTimeResponse(buffer, length);
        int measuredDrift = utilCalculateClockDrift(currentPanelTime);
        if (measuredDrift > 1) {
          toPanelSendTimeUpdate();
          break; 
        }
      }
      break; 

    case PANEL_RESP_ZONE_STATUS_RECEIVED: {
      String zoneJson = buildZoneStatusJson(buffer);
      // Consolidated outbound lane replaces manual client connection gate tracking
      toTelnetClientSendLog("--- New Zone Status Update (JSON) ---");
      toTelnetClientSendLog(zoneJson);
      
      waitingForPanelResponse = false; 
      break;
    }

    case PANEL_RESP_PARTITION_STATUS_RECEIVED: {
      String partJson = buildPartitionStatusJson(buffer);
      // Consolidated outbound lane replaces partition connection tracking
      toTelnetClientSendLog("--- New Partition Status Update (JSON) ---");
      toTelnetClientSendLog(partJson);

      waitingForPanelResponse = false; 
      break;
    }
    
    case PANEL_RESP_INVALID_OR_CORRUPT:
      waitingForPanelResponse = false; 
      break;
    
    case PANEL_RESP_AUTH_SUCCESS:
      if (currentSystemState == STATE_INITIAL_AUTH) {
        // Step forward into the structural database download state!
        currentSystemState = STATE_SYNC_DIRECTORY;
        waitingForPanelResponse = false; // Clear the gate so the next manager loop can poll 'Dp'
        
        toTelnetClientSendLog("BOOT ENGINE: Auth approved. Moving to STATE_SYNC_DIRECTORY.");
      }

      if (currentSystemState == STATE_NEED_AUTH) {
        currentSystemState = STATE_RUNNING_HEARTBEAT;
        waitingForPanelResponse = false; // Clear the gate so the next manager loop can poll 'Dp'

      }
      break;
      



    case PANEL_RESP_AUTH_REJECTED:
      // FAIL-SAFE PATH: A serious authentication failure has occurred!
      currentSystemState = STATE_AUTH_FAILED;
      waitingForPanelResponse = true; // Permanently FREEZE the transmitter gate
      
      toTelnetClientSendLog("CRITICAL ERROR: PANEL REJECTED SECURITY TOKENS!");
      toTelnetClientSendLog("CRITICAL ERROR: System frozen in STATE_AUTH_FAILED for security.");
      break;

    case PANEL_RESP_LOG_ACK_SUCCESS:
      currentSystemState = STATE_RUNNING_HEARTBEAT;
      waitingForPanelResponse = false; 
      break;


    case PANEL_RESP_UNKNOWN_REJECTION:
      currentSystemState = STATE_AUTH_FAILED;
      waitingForPanelResponse = true; // Permanently FREEZE the transmitter gate
      
      toTelnetClientSendLog("CRITICAL ERROR: UNKNOWN PANEL REJECTION!");
      toTelnetClientSendLog("CRITICAL ERROR: System frozen in STATE_AUTH_FAILED for security.");
      break;


    default:
      break;
  }
}







void toTelnetClientSendLog(const String& coreMessage) {
  if (!telnetClient || !telnetClient.connected()) {
    return;
  }

  // Print a tight log row using fast native appends (No heavy double \r\n padding)
  telnetClient.println(coreMessage);
}


PanelResponseType fromPanelDecodeResponse(const byte* incomingBuffer, int incomingLength) {
  // 1. Structural Validation Guard
  if (!utilIsIncomingPacketValid(incomingBuffer, incomingLength)) {
    return PANEL_RESP_INVALID_OR_CORRUPT;
  }
  
  // 2. Extract the 2-character ASCII command header from its exact payload indices
  byte headerChar1 = incomingBuffer[4];
  byte headerChar2 = incomingBuffer[5];



  // CORRECTED CONFIGURATION STEP: Match 'D' 'Z' (0x44, 0x5A) -> Panel Zone Names Text Directory Page
  if (headerChar1 == 0x44 && headerChar2 == 0x5A) {
    return PANEL_RESP_ZONE_TEXT_RECEIVED;
  }


  // CORRECTED CONFIGURATION STEP: Match 'D' 's' (0x44, 0x73) -> Panel Settings Directory Page
  if (headerChar1 == 0x44 && headerChar2 == 0x73) {
    return PANEL_RESP_SETTINGS_DATA_RECEIVED;
  }


  // Match 'D' 'p' (0x44, 0x70) -> Panel responded with Directory Profile Page Data
  if (headerChar1 == 0x44 && headerChar2 == 0x70) {
    return PANEL_RESP_DIRECTORY_DATA_RECEIVED;
  }

  // Match 'A' (0x41) inside an SH packet -> Authentication Acknowledgment
  if (headerChar1 == 0x41) {
    // Read the explicit status mode index byte sitting at index 5
    byte responseModeIndex = incomingBuffer[5];
    
    if (responseModeIndex == 0x01) {
      toTelnetClientSendLog("PARSER: Security token accepted (0x01)!");
      return PANEL_RESP_AUTH_SUCCESS; 
    } 
    else if (responseModeIndex == 0x02) {
      toTelnetClientSendLog("PARSER: Log record cleared successfully (0x02)!");
      return PANEL_RESP_LOG_ACK_SUCCESS;
    } 
    else {
      toTelnetClientSendLog("PARSER: Warning - Unhandled 0x41 status parameter received.");
      return PANEL_RESP_UNKNOWN_REJECTION; 
    }
  }


  // Match 'D' 'i' (0x44, 0x69) -> Panel responded to our Boot Discovery Inquiry!
  if (headerChar1 == 0x44 && headerChar2 == 0x69) {
    return PANEL_RESP_PANEL_FOUND;
  }

  // Match 'D' 'L' (0x44, 0x4C) -> Panel responded to our Data Link Handshake
  if (headerChar1 == 0x44 && headerChar2 == 0x4C) {
    byte dataLength = incomingBuffer[3]; 
    if (dataLength == 0x03) {
      return PANEL_RESP_STATUS_NORMAL; // Standard empty heartbeat pulse
    } 
    else if (dataLength > 0x03) {
      return PANEL_RESP_STATUS_ALERT_EVENT; // Contains live event data!
    } 
    else {
      return PANEL_RESP_STATUS_MALFORMED;
    }
  }

  // Match 'N' (0x4E) -> Panel responded to our Device Ready Check with a keep-alive
  // Note: Your original comment noted "Match 'N' (0x4E)", but buffer[5] is actually 0x05, 
  // which means it maps to the second payload byte of the SH frame!
  if (headerChar1 == 0x4E && headerChar2 == 0x05) {
    return PANEL_RESP_NO_EVENTS_PENDING;
  }

  // Match 'D' 'd' (0x44, 0x64) -> Panel responded with its internal Date/Time values
  if (headerChar1 == 0x44 && headerChar2 == 0x64) {
    return PANEL_RESP_TIME_DATA_RECEIVED;
  }
  
  // Match 'S' 'U' (0x53, 0x55) -> Status Update Macro Dump (Zones)
  if (headerChar1 == 0x53 && headerChar2 == 0x55) {
    return PANEL_RESP_ZONE_STATUS_RECEIVED;
  }

  // Match 'S' 'N' (0x53, 0x4E) -> Partition Status (Armed & Alarm States)
  if (headerChar1 == 0x53 && headerChar2 == 0x4E) {
    return PANEL_RESP_PARTITION_STATUS_RECEIVED;
  }

  return PANEL_RESP_UNKNOWN_TYPE; 
}






PanelDirectoryPage fromPanelParseDirectoryPage(const byte* buffer, int length, int currentActivePage) {
  PanelDirectoryPage page;
  
  // 1. Bind State Alignment properties
  page.pageIndex      = currentActivePage;
  page.sequenceNumber = buffer[2];
  page.rawLength      = buffer[3];

  // 2. Extract the exact 8-byte data block from payload indices 6 to 13
  // e.g. [FF 83 00 00 00 00 00 00]
  char hexBuffer[32] = "";
  int charOffset = 0;

  for (int i = 0; i < 8; i++) {
    // Isolate the wire byte cleanly
    page.payloadBytes[i] = buffer[6 + i];
    
    // Format the byte into a scannable text string tracking payload signatures
    charOffset += sprintf(hexBuffer + charOffset, "%02X ", page.payloadBytes[i]);
  }
  
  page.hexVisualization = String(hexBuffer);
  return page;
}






PanelDiscoveryInfo fromPanelParseDiscoveryResponse(const byte* buffer, int length) {
  PanelDiscoveryInfo info;
  
  // 1. Extract structural protocol metadata from fixed packet offsets
  info.sequenceNumber = buffer[2];
  info.dataLength     = buffer[3];

  // 2. Extracted Hardware Profile Code Mapping Slot
  // The raw profile bytes sit strictly from index 7 to index 14:
  // [0x33, 0x30, 0x30, 0x30, 0x32, 0x38, 0x30, 0x30] -> "30002800"
  
  char charBuffer[9];
  for (int i = 0; i < 8; i++) {
    charBuffer[i] = (char)buffer[7 + i];
  }
  charBuffer[8] = '\0'; // Append null terminator safely
  info.modelProfileCode = String(charBuffer);
  

  return info;
}













//It seems like PIN isn't required
bool preparePinSubmission(byte* packetBuffer, byte currentSequenceID, const char* pin) {
  // Ensure the sequence ID is strictly clamped between 0 and 15


  // --- Header Assembly ---
  packetBuffer[0] = 0x53; // Start of Frame ('S')
  packetBuffer[1] = 0x52; // Message Type ('R')

  packetBuffer[3] = 0x08; // Data Length (8 payload bytes follow)
  packetBuffer[4] = 0x44; // 'D'
  packetBuffer[5] = 0x75; // 'u' (PIN command)
  
  // --- PIN Copy & Left Alignment Loop ---
  int pinLen = strlen(pin);
  int pinAsciiSum = 0;

  for (int i = 0; i < 6; i++) {
    if (i < pinLen) {
      packetBuffer[6 + i] = pin[i];
    } else {
      packetBuffer[6 + i] = '0'; // Trailing zero padding ('0' = 0x30)
    }
    // Accumulate the raw ASCII byte values for the validation step
    pinAsciiSum += packetBuffer[6 + i];
  }
  
  utilFinalisePacket(packetBuffer);
  return true;
}






/**
 * Assembles and dispatches a Zone Bypass command to the panel motherboard.
 */
void toPanelSendBypassCommand(int zoneNum, bool setBypass, const char* rawPin) {
  if (rawPin == NULL) return;
  toPanelQueueAuthChallenge();
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  memset(txBuffer, 0, sizeof(txBuffer));

  // --- Header Assembly ---
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x57; // Command Group Format 'W' (Write Request)
  txBuffer[3] = 0x0A; // Data Length (Exactly 10 payload data bytes follow)
  
  // --- Zone Bypass Action Token ---
  txBuffer[4] = 0x41; // 'A'
  txBuffer[5] = 0x42; // 'B' (Bypass Allocation)
  
  // --- Dynamic PIN Scrambling Engine ---
  char paddedPin[6] = {'0', '0', '0', '0', '0', '0'};
  int rawLen = strlen(rawPin);
  for (int i = 0; i < 6; i++) {
    if (i < rawLen) paddedPin[i] = rawPin[i];
  }

  // Apply the verified IDS x64 permutation matrix
  txBuffer[6]  = paddedPin[4]; // Output 0 <- Input 4
  txBuffer[7]  = paddedPin[2]; // Output 1 <- Input 2
  txBuffer[8]  = paddedPin[1]; // Output 2 <- Input 1
  txBuffer[9]  = paddedPin[5]; // Output 3 <- Input 5
  txBuffer[10] = paddedPin[3]; // Output 4 <- Input 3
  txBuffer[11] = paddedPin[0]; // Output 5 <- Input 0
  
  // --- Parameter 1: Target Zone Selection (0-indexed translation) ---
  txBuffer[12] = (byte)((zoneNum - 1) & 0xFF);
  
  // --- Parameter 2: Bypass Operational State Flag ---
  txBuffer[13] = setBypass ? 0x01 : 0x00;

  // --- Finalize and Transmit ---
  utilFinalisePacket(txBuffer);
  toPanelSendData(txBuffer);
}












/**
 * Assembles and dispatches an Arm/Disarm command to the panel motherboard.
 */
void toPanelSendArmCommand(int partitionNum, bool setArm, int profileNum, const char* rawPin) {
  if (rawPin == NULL) return;
  toPanelQueueAuthChallenge();
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  memset(txBuffer, 0, sizeof(txBuffer));

  // --- Header Assembly ---
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x57; // Command Group Format 'W' (Write Request)
  txBuffer[3] = 0x0A; // Data Length (Exactly 10 payload data bytes follow)
  
  // --- Arm/Disarm Action Token ---
  txBuffer[4] = 0x41; // 'A'
  txBuffer[5] = 0x41; // 'A'
  
  // --- Dynamic PIN Scrambling Engine ---
  char paddedPin[6] = {'0', '0', '0', '0', '0', '0'};
  int rawLen = strlen(rawPin);
  for (int i = 0; i < 6; i++) {
    if (i < rawLen) paddedPin[i] = rawPin[i];
  }

  // Apply the verified IDS x64 permutation matrix
  txBuffer[6]  = paddedPin[4]; // Output 0 <- Input 4
  txBuffer[7]  = paddedPin[2]; // Output 1 <- Input 2
  txBuffer[8]  = paddedPin[1]; // Output 2 <- Input 1
  txBuffer[9]  = paddedPin[5]; // Output 3 <- Input 5
  txBuffer[10] = paddedPin[3]; // Output 4 <- Input 3
  txBuffer[11] = paddedPin[0]; // Output 5 <- Input 0
  
  // --- Parameter 1: Partition Assignment (0-indexed) ---
  txBuffer[12] = (byte)((partitionNum - 1) & 0xFF);
  
  // --- Parameter 2: Mode Byte Assembly ---
  byte modeByte = 0x00;
  if (!setArm) {
    modeByte = 0x00; 
  } else {
    if (profileNum == 1) {
      modeByte = 0x01; 
    } else {
      byte stayProfileOffset = (byte)(profileNum - 2); 
      modeByte = (byte)((stayProfileOffset << 4) | 0x02);
    }
  }
  txBuffer[13] = modeByte;

  // --- Finalize and Transmit ---
  utilFinalisePacket(txBuffer);
  toPanelSendData(txBuffer);
}




/**
 * Dispatches a Write-ACK 'WDL' frame down the bus using the 0x57 message type.
 * Tells the panel motherboard to officially acknowledge and advance the log index.
 */
void toPanelSendLogAck() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];

  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x57; // 🚨 MESSAGE TYPE: 0x57 ('W') for Write/ACK!
  txBuffer[2] = 0x00; // Sequence (handled by finalizer)
  txBuffer[3] = 0x02; // Length (2 payload bytes follow)
  txBuffer[4] = 0x44; // 'D'
  txBuffer[5] = 0x4C; // 'L' (Log)

  utilFinalisePacket(txBuffer);
  toPanelSendData(txBuffer);
}





/**
 * Dispatches an explicit Authorization Request to the panel motherboard.
 */
void toPanelSendRequestAuth() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];

  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x48; // Message Request Type 'H' (Handshake/Status)
  txBuffer[3] = 0x02; // Payload Length (2 data bytes follow)
  txBuffer[4] = 0x41; // ASCII 'A' (Authorization Request)
  txBuffer[5] = 0x01; // Request parameter initializer bit

  utilFinalisePacket(txBuffer);
  toPanelSendData(txBuffer);
}








/**
 * Utility helper that assembles a beautifully formatted HEX trace row 
 * and streams it directly to the active Telnet client terminal interface.
 */
void utilLogRawPacket(const String& direction, const byte* packet, int frameSize) {
  if (packet == NULL || frameSize <= 0 || !telnetClient || !telnetClient.connected()) {
    return;
  }

  // 1. Build the visual payload logging row
  String hexLog = direction; // Starts with your custom direction identifier
  
  for (int i = 0; i < frameSize; i++) {
    if (packet[i] < 0x10) {
      hexLog += "0"; // Force leading zero padding for single-digit hex tokens
    }
    hexLog += String(packet[i], HEX) + " ";
  }
  
  // 2. Make the hex rows uniform and uppercase for easier scanning
  hexLog.toUpperCase();
  
  // 3. Stream the finalized text row straight out to your network port
  toTelnetClientSendLog(hexLog);
}










void utilGenerateChecksumSRDi(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract the sequence counter from its fixed header index
  byte seq = packet[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 sits exactly 2 slots before EOF

  // 3. Mathematical Calculations clamped cleanly to 8-bit bounds
  byte val = (0x02 + seq) & 0xFF;
  byte chk = (0x93 + (0x04 * seq)) & 0xFF;

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; // Trailer byte ('d')
}





void utilGenerateChecksumSCAS(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract variables directly from their fixed header indices
  byte seq = packet[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 sits exactly 2 slots before EOF

  // 3. Mathematical Calculations (with explicit 16-bit carry tracking)
  uint16_t sum1 = 0xF3 + seq;
  byte val = (sum1 + (sum1 >> 8)) & 0xFF;

  uint16_t sum2 = 0xCD + (seq * 0x0A);
  byte chk = (sum2 & 0xFF) + (sum2 >> 8); // Carry reinjection line

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; // Ensures the 'eof' byte is locked at the tail end
}


void utilGenerateChecksumSRDu(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract variables from the fixed header slots
  int seq    = packet[2];
  int payloadLenWithCmds  = packet[3];
  int payloadDataLenOnly = payloadLenWithCmds - 2;

  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // --- Calculate 'val' ---
  // Sum every single byte starting from index 0 right up to the doorstep of valIndex!
  // This avoids reading any old leftover ghost buffer data sitting in trailing registers.
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += packet[i];
  }
  
  // Apply the subtraction constraint
  byte val = (byte)((totalSum - 0x51) & 0xFF);


  int payloadScore = 0;
  int payloadStartIndex = 6;

  
  for (int i = 0; i < payloadDataLenOnly; i++) {
    byte b = packet[payloadStartIndex + i];
    int digit = b - 0x30;       // Convert ASCII character to raw numerical digit
    int weight = payloadDataLenOnly - i;    // Descending weight: length, length-1, ... down to 1
    payloadScore += (digit * weight);
  }

  // --- Calculate 'chk' ---
  // Replicates find_calculated_checksum_SRDu logic locally
  int rawChecksum = payloadScore + 0x1E + (seq * 10);

  // Carry bit reinjection loop matching the 'while raw > 0xFF' block
  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)(rawChecksum & 0xFF);

  // 3. In-Place Writing (Modifying the original buffer slots directly)
  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; // Trailer byte ('d')
}


void utilGenerateChecksumSRDR(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = packet[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // 3. Mathematical Calculations clamped cleanly to 8-bit bounds
  byte val = (0xEA + seq) & 0xFF;
  byte chk = (0x7C + 0x04 * seq) & 0xFF;

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; // Trailer byte ('d')
}



void utilGenerateChecksumSRDL(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = packet[2];

  // 2. DYNAMIC PROTOCOL SIZING
  // Automatically calculates total frame size based on the length property at index 3
  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // 3. Mathematical Calculations clamped cleanly to 8-bit bounds
  byte val = (0xE4 + seq) & 0xFF;
  byte chk = (0x76 + (0x04 * seq)) & 0xFF;

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; // Trailer byte ('d') safely sealing the true end of the frame
}






void utilGenerateChecksumSRDd(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract variables into clean native integer trackers
  int seq = packet[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // 3. Mathematical Calculations (tracking potential 16-bit carry overflows)
  int sum1 = 0xFC + seq;
  byte val = (byte)((sum1 + (sum1 >> 8)) & 0xFF);

  byte chk = (byte)((0x8E + (seq * 0x04)) & 0xFF);

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; // Trailer byte ('d') safely sealing the exact end of the frame
}





void utilGenerateChecksumWDT(byte* packet) {
  if (packet == NULL) return;

  int frameSize = utilCalculateFrameSize(packet);
  int eofIndex = frameSize - 1; 
  int chkIndex = frameSize - 2; 
  int valIndex = frameSize - 3; 

  // 1. Accumulate the running additive sum for VAL
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += packet[i];
  }
  byte val = (byte)(totalSum - 0x52);


  int weightedSum = 0;
  for (int i = 1; i < valIndex; i++) {
    int weight = valIndex - i;      // descending: valIndex-1, valIndex-2, ..., 1
    weightedSum += packet[i] * weight;
  }
  // Optional additive constant for this message type.
  // Verified against 7 real captures with CONST = 0x00 - no offset needed here.
  // (Other message types you've decoded may require a nonzero CONST at this point.)
  const int CHK_CONST_0x57 = 0x00;

  int rawChecksum = weightedSum + CHK_CONST_0x57;

  // Carry bit reinjection loop (one's-complement / mod-255 style end-around carry)
  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)(rawChecksum & 0xFF);

  packet[valIndex] = val;
  packet[chkIndex] = chk;

  // 3. Seal the packet container
  packet[eofIndex] = 0x64; 
}



void utilGenerateChecksumSRDpsZ(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract variables into clean native integer trackers
  int seq = packet[2];
  int cmdByte    = packet[5]; // Index 5 holds your 'p' (0x70) or 's' (0x73) token
  int targetIdx  = packet[6]; // Index 6 holds your page or sub-index identifier
  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container (Index 9)
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF (Index 8)
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF (Index 7)

  int headerSum = 0;
  for (int i = 0; i < valIndex; i++) {
    headerSum += packet[i];
  }
  byte val = (byte)(0x9A + seq + targetIdx + cmdByte);
    if (((byte)(val - 1)) >= 0xF0)
      val--;
  byte chk = (byte)(0xC7 + (5 * seq) + targetIdx + (2 * cmdByte));
     if ((byte)(chk + 1) <= 0x1F)
      chk++;

  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; // Trailer byte ('d') safely sealing the exact end of the frame
}



void utilGenerateChecksumSWDL(byte* packet) {
  if (packet == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = packet[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(packet);
  
  int eofIndex = frameSize - 1; 
  int chkIndex = frameSize - 2; 
  int valIndex = frameSize - 3; 


  byte val = (0xE9 + seq) & 0xFF;        // 0xE9 + 4 = 0xED (100% Wire Match!)
  byte chk = (0x8F + (0x04 * seq)) & 0xFF; // 0x8F + 16 = 0x9F (100% Wire Match!)

  // 4. In-Place Writing
  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64; 
}



int utilCalculateFrameSize(const byte* packet) {
  if (packet == NULL || packet[0] != 0x53) return 0;
  // Extract the explicit protocol data length property from index slot 3
  byte embeddedLength = packet[3];
  int totalFrameSize = embeddedLength + 7;

  return totalFrameSize;
}





void utilGenerateChecksumSWA(byte* packet) {
  if (packet == NULL) return;

  int seq = packet[2];
  int payloadLenWithCmds = packet[3];       // = 10 (MSG+CMD+8 data bytes)

  int frameSize = utilCalculateFrameSize(packet);
  int eofIndex = frameSize - 1;
  int chkIndex = frameSize - 2;
  int valIndex = frameSize - 3;

  // --- VAL (unchanged) ---
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += packet[i];
  }
  byte val = (byte)((totalSum - 0x51) & 0xFF);

  // --- CHK ---
  // Weighted sum now spans MSG + CMD + all DATA bytes (indices 4..13),
  // NOT just the data portion. This matters because MSG/CMD can vary
  // (e.g. 'A''B' vs 'A''A') and must be included, not folded into a constant.
  int payloadScore = 0;
  int scoreLen = payloadLenWithCmds;   // 10
  for (int i = 0; i < scoreLen; i++) {
    byte b = packet[4 + i];
    int digit = b - 0x30;
    int weight = scoreLen - i;
    payloadScore += (digit * weight);
  }

  const int CHK_CONST = 0x38;   // updated - was wrong before because it absorbed CMD's contribution
  const int SEQ_WEIGHT = 12;    // unchanged

  int rawChecksum = payloadScore + CHK_CONST + (seq * SEQ_WEIGHT);

  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)rawChecksum;

  packet[valIndex] = val;
  packet[chkIndex] = chk;
  packet[eofIndex] = 0x64;
}















void utilFinalisePacket(byte* packet) {
  if (packet == NULL) return;


  panelEngineAdvanceSequence();
  packet[2] = (byte)(globalHyypSequence & 0x0F);

  

  // 1. Extract structural routing headers into efficient native 32-bit integers
  int msg_type     = packet[1];
  int payload_type = packet[4];
  int payload_cmd  = packet[5];

  // Match 'R' (0x52) + 'D' (0x44) + 'L' (0x4C) -> Data Link Initiation
  if (msg_type == 0x52 && payload_type == 0x44 && payload_cmd == 0x4C) {
    utilGenerateChecksumSRDL(packet);
    return;
  }

  // Match 'R' (0x52) + 'D' (0x44) + 'R' (0x52) -> Device Ready Pulse
  if (msg_type == 0x52 && payload_type == 0x44 && payload_cmd == 0x52) {
    utilGenerateChecksumSRDR(packet);
    return;
  }

  // Match 'R' (0x52) + 'D' (0x44) + 'u' (0x75) -> Variable Length User Command Text
  if (msg_type == 0x52 && payload_type == 0x44 && payload_cmd == 0x75) {
    utilGenerateChecksumSRDu(packet);
    return;
  }

  // Match 'R' (0x52) + 'D' (0x44) + 'd' (0x64) -> Session Teardown Disconnect
  if (msg_type == 0x52 && payload_type == 0x44 && payload_cmd == 0x64) {
    utilGenerateChecksumSRDd(packet);
    return;
  }

  // Match 'C' (0x43) + 'A' (0x41) + 'S' (0x53) -> Security Authentication Challenge
  if (msg_type == 0x43 && payload_type == 0x41 && payload_cmd == 0x53) {
    utilGenerateChecksumSCAS(packet);
    return;
  }

  // Match 'R' (0x52) + 'D' (0x44) + 'i' (0x69) -> Device Discovery Inquiry
  if (msg_type == 0x52 && payload_type == 0x44 && payload_cmd == 0x69) {
    utilGenerateChecksumSRDi(packet);
    return;
  }

  // 🧪 EXPLICIT DIRECTORY ROUTING:
  // Match Request + 'D' + ('p' Directory, 's' Settings, or 'Z' Zone Names) with Length 3
  if (msg_type == 0x52 && payload_type == 0x44 && 
     (payload_cmd == 0x70 || payload_cmd == 0x73 || payload_cmd == 0x5A ) && 
      packet[3] == 0x03) {
    utilGenerateChecksumSRDpsZ(packet);
    return;
  }


  // Match Write Type 'W' (0x57) + 'D' (0x44) + 'T' (0x54) -> Date/Time Write Update
  if (msg_type == 0x57 && payload_type == 0x44 && payload_cmd == 0x54) {
    utilGenerateChecksumWDT(packet); // Routes safely to your placeholder stub!
    return;
  }

  // Match Write Type 'W' (0x57) + 'D' (0x44) + 'L' (0x4C) -> Log Write Update
  if (msg_type == 0x57 && payload_type == 0x44 && payload_cmd == 0x4C) {
    utilGenerateChecksumSWDL(packet); // Routes safely to your placeholder stub!
    return;
  }

  // Match Write Type 'W' (0x57) + 'A' (0x41) + ('A'|'B' | 'O') -> Arm or Bypass Write Update
  if (msg_type == 0x57 && payload_type == 0x41 && (payload_cmd == 0x41 || payload_cmd == 0x42 || payload_cmd == 0x4F)) {
    // Routes safely to your specialized verification finalizer stub!
    utilGenerateChecksumSWA(packet); 
    return;
  }



  // ==========================================================================
  // Assemble a diagnostic message highlighting the unhandled header characters
  String errorMsg = "CRITICAL: Rejected outbound packet finalisation! Unknown command frame layout. Header: [";
  errorMsg += String(msg_type, HEX) + " " + String(payload_type, HEX) + " " + String(payload_cmd, HEX) + "]";
    // Fire the warning notification straight out to your web client terminal interface
  toTelnetClientSendLog("BOOT ENGINE: " + errorMsg);

  // Hard execution cut: return nothing. The packet remains safely untransmitted.
  return;
}




/**
 * 
 * HardwareChecksum = (FlatSumFromIndex0 + (4 * SequenceID) + 0x5B) & 0xFF
* HardwareChecksum = (FlatSumFromIndex0 + (4 * SequenceID) + 0x53) & 0xFF

 * 
 */





/**
 * End of packet builders
 * 
 */


String buildZoneStatusJson(const byte* incomingBuffer) {

  return "123";
}




String buildPartitionStatusJson(const byte* incomingBuffer) {
  JsonDocument doc;
  JsonArray partitionArray = doc.to<JsonArray>();

  const int dataStartIndex = 6;

  for (int i = 0; i < 4; i++) {
    byte armedByte = incomingBuffer[dataStartIndex + i];
    byte alarmByte = incomingBuffer[dataStartIndex + 4 + i];

    // Extract raw nibbles (Right-to-Left)
    byte armNibbleOdd  = armedByte & 0x0F;        // Partition 1, 3, 5, 7
    byte armNibbleEven = (armedByte >> 4) & 0x0F;  // Partition 2, 4, 6, 8

    byte alarmNibbleOdd  = alarmByte & 0x0F;
    byte alarmNibbleEven = (alarmByte >> 4) & 0x0F;

    int oddPartNum  = (i * 2) + 1;
    int evenPartNum = (i * 2) + 2;

    // --- Clean State Resolution Lambda ---
    auto resolveStatus = [](byte armNibble, byte alarmNibble) -> const char* {
      if (alarmNibble == 1) {
        return "Triggered"; // Alarm is actively ringing!
      }
      switch (armNibble) {
        case 1:  return "Away Armed";
        case 2:  return "Stay Armed";
        default: return "Disarmed";
      }
    };

    // Append Odd Partition
    JsonObject pOdd = partitionArray.add<JsonObject>();
    pOdd["partition"] = oddPartNum;
    pOdd["status"] = resolveStatus(armNibbleOdd, alarmNibbleOdd);

    // Append Even Partition
    JsonObject pEven = partitionArray.add<JsonObject>();
    pEven["partition"] = evenPartNum;
    pEven["status"] = resolveStatus(armNibbleEven, alarmNibbleEven);
  }

  String jsonOutput;
  serializeJson(doc, jsonOutput);
  return jsonOutput;
}




String parseZonesToJSON(const byte* zoneData) {
  // Allocate memory for the JSON document (64 zones * roughly 40 bytes each)
  JsonDocument doc;
  JsonArray zonesArray = doc.to<JsonArray>();

  // Loop through all 32 bytes of zone data
  for (int i = 0; i < 32; i++) {
    byte currentByte = zoneData[i];

    // Extract the two zones from this byte (Right-to-Left)
    byte rightNibble = currentByte & 0x0F;        // Odd Zone
    byte leftNibble = (currentByte >> 4) & 0x0F;  // Even Zone

    // Calculate actual Zone Numbers (1-indexed)
    int oddZoneNum = (i * 2) + 1;
    int evenZoneNum = (i * 2) + 2;

    // --- Helper Lambda to Map Nibble States ---
    auto mapState = [](byte nibble) -> const char* {
      switch (nibble) {
        case 1:  return "Violated";
        case 4:  return "Bypassed";
        default: return "Normal"; // 0 and any unmapped bits
      }
    };

    // Add Odd Zone object to array
    JsonObject zOdd = zonesArray.add<JsonObject>();
    zOdd["zone"] = oddZoneNum;
    zOdd["status"] = mapState(rightNibble);

    // Add Even Zone object to array
    JsonObject zEven = zonesArray.add<JsonObject>();
    zEven["zone"] = evenZoneNum;
    zEven["status"] = mapState(leftNibble);
  }

  // Serialize the JSON structure into a string
  String jsonOutput;
  serializeJson(doc, jsonOutput);
  return jsonOutput;
}


String utilGenerateTelemetryJson(const byte* buffer, const ParsedAlarmEvent& ev) {
  // Extract date and time components from fixed packet index boundaries
  int year   = 2000 + buffer[6];
  int month  = buffer[7];
  int day    = buffer[8];
  int hour   = buffer[9];
  int minute = buffer[10];
  int second = buffer[11];

  char timestamp[25];
  sprintf(timestamp, "%04d-%02d-%02dT%02d:%02d:%02d", year, month, day, hour, minute, second);

  // Compile JSON using continuous flat concatenation to ensure low heap usage
  String json = "{";
  json += "\"timestamp\":\"" + String(timestamp) + "\",";
  json += "\"partition_id\":" + String(ev.partitionId) + ",";
  json += "\"partition_name\":\"" + ev.partitionName + "\",";
  json += "\"stay_profile_num\":" + String(ev.stayProfileNum) + ",";
  json += "\"family_anchor_hex\":\"0x" + String(ev.familyAnchor, HEX) + "\",";
  json += "\"family_name\":\"" + ev.familyName + "\",";
  json += "\"action_modifier_hex\":\"0x" + String(ev.actionModifier, HEX) + "\",";
  json += "\"action_name\":\"" + ev.actionName + "\",";
  json += "\"parameter_raw_hex\":\"0x" + String(ev.parameter, HEX) + "\",";
  json += "\"summary\":\"" + ev.fullSummary + "\"";
  json += "}";

  return json;
}



ParsedAlarmEvent fromPanelParseTelemetryEvent(const byte* buffer) {
  ParsedAlarmEvent ev;
  
  // 1. Extract raw 4-byte telemetry vector using explicit packet array index slots
  ev.actionModifier   = buffer[12];
  ev.rawPartitionByte = buffer[13];
  ev.familyAnchor     = buffer[14];
  ev.parameter        = buffer[15];

  // 2. Decode Split-Nibble Register at Index 13 (Partition ID & Profile Number)
  // Low 4 bits isolate Partition (0=P1, 1=P2, 2=P3, 3=P4)
  ev.partitionId   = (ev.rawPartitionByte & 0x0F) + 1; 
  ev.partitionName = "Partition " + String(ev.partitionId);

  // High 4 bits track the Profile Number shift (0=Profile 1, 1=Profile 2, etc.)
  ev.stayProfileNum = (ev.rawPartitionByte >> 4) + 1;

  // 3. Decode the Core Family Anchor Matrix (Index 14)
  switch (ev.familyAnchor) {
    case 0x83: ev.familyName = "Stay Armed Profiles"; break;
    case 0x82: ev.familyName = "Away Arming and Transits"; break;
    case 0x84: ev.familyName = "Stay and Go Operations"; break;
    case 0x03: ev.familyName = "Bypassed Arming Finality"; break;
    case 0x01: ev.familyName = "Disarmed / Idle State"; break;
    default:   ev.familyName = "Unknown Family Anchor (" + String(ev.familyAnchor, HEX) + ")"; break;
  }

  // 4. Decode the Action Modifier Matrix (Index 12)
  switch (ev.actionModifier) {
    case 0x55: ev.actionName = "Countdown Commenced / In Progress"; break;
    case 0x02: ev.actionName = "Transition Cancelled / Aborted"; break;
    case 0x00: ev.actionName = "State Concluded / Locked Secure"; break;
    case 0x07: ev.actionName = "Armed Secure with Active Bypass"; break;
    case 0x36: ev.actionName = "Disarm Successfully Executed from Stay"; break;
    default:   ev.actionName = "Modifier Context (" + String(ev.actionModifier, HEX) + ")"; break;
  }

  // 5. Build Human-Readable Combined Summary Sentence
  if (ev.familyAnchor == 0x01 && ev.actionModifier == 0x36) {
    ev.fullSummary = ev.partitionName + ": Fully Disarmed from Stay State";
  } 
  else if (ev.familyAnchor == 0x01 && ev.actionModifier == 0x02) {
    // Parameter 0x83 isolates a standard Disarm from Away from a countdown cancel
    if (ev.parameter == 0x83) {
      ev.fullSummary = ev.partitionName + ": Fully Disarmed from Away State";
    } else {
      ev.fullSummary = ev.partitionName + ": Active Exit Countdown Cancelled/Aborted";
    }
  }
  else if (ev.familyAnchor == 0x82 && ev.actionModifier == 0x55) {
    ev.fullSummary = ev.partitionName + ": Away Arm Exit Countdown Commenced";
  }
  else if (ev.familyAnchor == 0x82 && ev.actionModifier == 0x00) {
    ev.fullSummary = ev.partitionName + ": Fully Away Armed (Standard Complete)";
  }
  else if (ev.familyAnchor == 0x84 && ev.actionModifier == 0x55) {
    ev.fullSummary = ev.partitionName + ": 'Stay and Go' Exit Countdown Commenced";
  }
  else if (ev.familyAnchor == 0x03 && ev.actionModifier == 0x07) {
    ev.fullSummary = ev.partitionName + ": Fully Away Armed (With Active Zone Bypass)";
  }
  else if (ev.familyAnchor == 0x83) {
    // Uses the high-nibble dynamic profile result instead of hardcoded checks
    ev.fullSummary = ev.partitionName + ": Fully Stay Armed (Profile " + String(ev.stayProfileNum) + ")";
  }
  else {
    ev.fullSummary = ev.partitionName + " Status Update (Mod:0x" + String(ev.actionModifier, HEX) + " Fam:0x" + String(ev.familyAnchor, HEX) + ")";
  }

  return ev;
}











/**
 * Parses an incoming panel response packet to extract its current clock state.
 * 
 * @param incomingBuffer The raw byte array received from the panel.
 * @param length         The total length of the received packet.
 * @return               A populated PanelDateTime struct containing the calendar values.
 */
PanelDateTime fromPanelParseTimeResponse(const byte* incomingBuffer, int length) {
  PanelDateTime panelClock = {0, 0, 0, 0, false};

  // 1. Safety check: Ensure it matches the 12-byte frame size of a panel clock response
  if (length < 12) return panelClock;

  // 2. Verify packet integrity parameters: SOF ('S') and Header ('D', 'd')
  if (incomingBuffer[0] != 0x53 || incomingBuffer[4] != 0x44 || incomingBuffer[5] != 0x64) {
    return panelClock; 
  }

  // 3. Extract the raw hexadecimal payload bytes from their exact array slots
  panelClock.year   = (int)incomingBuffer[6]; // Index 6: 0x1A -> 26 (2026)
  panelClock.month  = (int)incomingBuffer[7]; // Index 7: 0x07 -> 7 (July)
  panelClock.day    = (int)incomingBuffer[8]; // Index 8: 0x01 -> 1 (1st)
  panelClock.minute = (int)incomingBuffer[9]; // Index 9: Live minute value
  panelClock.isValid = true;

  return panelClock;
}




   


bool utilIsIncomingPacketValid(const byte* packetBuffer, int totalLength) {
  if (packetBuffer == NULL || totalLength < 5) {
    return false;
  }

  // Verify baseline envelope markers match our x64 protocol law
  if (packetBuffer[0] != 0x53) return false; // Must start with 'S'
  if (packetBuffer[totalLength - 1] != 0x64) return false; // Must end with 0x64

  return true; // Pass structural inspection cleanly!
}




/**
 * Assembles, finalizes, and dispatches a Time/Date Sync Query down the wire.
 * Automatically handles sizing and engages the software interlock gate.
 */
void toPanelSendTimeSyncQuery() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];



  // 2. Pack the exact framed Date/Clock Query 'Rd' header layout
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x52; // Message Request Type 'R'

  txBuffer[3] = 0x02; // Data Length (Exactly 2 payload command bytes follow)
  txBuffer[4] = 0x44; // 'D'
  txBuffer[5] = 0x64; // 'd' (Date/Clock Header)
  
  // 3. Attach mathematical checksum and trailing 0x64 markers
  // Modifies the original buffer slots completely in-place
  utilFinalisePacket(txBuffer);
  
  // 4. Fire it straight out! Dynamic sizing ensures a perfect 9-byte hardware sweep.
  toPanelSendData(txBuffer);

  // 5. Keep the sequence counter rolling for sequential tracking indexes
  
}


void panelEngineWaitForAuth() {
  unsigned long guardTimeout = millis();
  while (currentSystemState == STATE_NEED_AUTH) {
    unsigned long now = millis();
    panelEngineCheckInboundTraffic(now); 
    if (now - guardTimeout > AUTH_TIMEOUT) {
      currentSystemState = STATE_RUNNING_HEARTBEAT;
      break; 
    }
  }
}



/**
 * 
 * Pulls current real-world parameters from the ESP's local background clock,
 * builds a 15-byte Time/Date Write packet, and dispatches it down the wire.
 */
void toPanelSendTimeUpdate() {
  toPanelQueueAuthChallenge();

  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  // 1. Fetch the raw time direct from the ESP's running background system clock
  time_t nowSeconds;
  time(&nowSeconds);

  // 2. Pass the system seconds into the calendar compiler structure
  struct tm *timeStructure = localtime(&nowSeconds);

  // 3. Extract the clean integer values into native ints
  int currentYear   = timeStructure->tm_year - 100; // e.g., 2026 -> 26
  int currentMonth  = timeStructure->tm_mon + 1;    // 0-indexed to 1-12 standard
  int currentDay    = timeStructure->tm_mday;       
  int currentHour   = timeStructure->tm_hour;       
  int currentMinute = timeStructure->tm_min;        
  int currentSecond = timeStructure->tm_sec;        

  // 4. Pack the exact framed Date/Clock Write layout
  txBuffer[0] = 0x53; // Start of Frame 'S'
  txBuffer[1] = 0x57; // Message Request Type 'W' 

  txBuffer[3] = 0x08; // Data Length (2 command bytes + 6 time data bytes follow)
  
  // 5. Insert the 'DT' (Date/Time Write) Command Token
  txBuffer[4] = 0x44; // 'D'
  txBuffer[5] = 0x54; // 'T'

  // 6. Inject the 6-byte clock parameters sequentially
  txBuffer[6] = (byte)(currentYear & 0xFF);
  txBuffer[7] = (byte)(currentMonth & 0xFF);
  txBuffer[8] = (byte)(currentDay & 0xFF);
  txBuffer[9] = (byte)(currentHour & 0xFF);
  txBuffer[10] = (byte)(currentMinute & 0xFF);
  txBuffer[11] = (byte)(currentSecond & 0xFF);

  // 7. Attach mathematical checksum and trailing 0x64 markers
  // Modifies the original buffer slots completely in-place EXACTLY once!

  

  utilFinalisePacket(txBuffer);
  
  // 8. Fire it straight out! Dynamic sizing ensures a perfect 15-byte hardware sweep.
  toPanelSendData(txBuffer);

  // 9. Keep the sequence counter rolling for sequential tracking indexes
  
}



/**
 * HARDCODED TROUBLESHOOTING TEST
 * Dispatches an identical historical wire burst to verify panel line compliance.
 */




void utilSynchroniseClock() {
  unsigned long now = millis();

  // 1. Guard Gate: Exit early if the designated interval has not passed yet
  if (now - lastNtpAttemptTime < ntpIntervalMs) {
    return;
  }
  lastNtpAttemptTime = now;


  if (!timeClient.update()) {
    return;
  }

  // 3. Extract and inject the raw Unix Epoch into the ESP8266's internal system clock
  time_t epochTime = timeClient.getEpochTime();
  struct timeval tv = { .tv_sec = epochTime, .tv_usec = 0 };
  settimeofday(&tv, NULL);

  // 4. Update state variables on first success (shifts retry from 60 seconds to 60 minutes)
  if (!localClockHasFirstSync) {
    localClockHasFirstSync = true;
    ntpIntervalMs = 3600000; 
  }
}



int utilCalculateClockDrift(PanelDateTime panelTime) {
  // 1. Structural Guard: Abort immediately if the incoming panel packet was malformed
  if (!panelTime.isValid) return -1;

  // 2. Fetch the raw total seconds running on the ESP's local background clock
  time_t nowSeconds;
  time(&nowSeconds);

  // 3. Pass the system seconds into the calendar compiler structure
  struct tm *timeStructure = localtime(&nowSeconds);

  // 4. Extract the clean integer value for the current live network minute
  int cachedDeviceMinute = timeStructure->tm_min;
  
  // 5. Calculate the raw difference in minutes between the panel and the ESP
  int driftMinutes = abs(panelTime.minute - cachedDeviceMinute);

  // 6. Handle hour-wrapping boundaries gracefully
  // (e.g., if panel says minute 59, but the ESP local clock says minute 01, drift is 2 mins, not 58)
  if (driftMinutes > 30) {
    driftMinutes = 60 - driftMinutes;
  }

  return driftMinutes;
}



/**
 * Monitors connection state variables and schedules routine panel time audits.
 * Call this function continuously inside your running heartbeat loop area.
 */
void panelEngineUpdateTimeSyncSchedule() {
  unsigned long now = millis();

  // 1. Guard Rule: If the ESP hasn't locked onto internet time yet, abort immediately.
  // We cannot audit the panel's drift until the ESP possesses an accurate reference clock!
  if (!localClockHasFirstSync) {
    return;
  }

  // 2. Guard Rule: If we are currently frozen waiting for the panel to finish 
  // answering a previous heartbeat query, skip this turn to prevent bus collisions.
  if (waitingForPanelResponse) {
    return;
  }

  // 3. Check if exactly 1 minute has elapsed since our last clock audit transaction
  if (now - lastPanelClockCheckTime >= panelClockCheckIntervalMs) {
    lastPanelClockCheckTime = now;

    // 4. Forcefully override the standard heartbeat loop window and fire an active 
    // Time/Date sync query packet down the wire right now
    toPanelSendTimeSyncQuery();
  }
}
