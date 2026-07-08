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

// Maximum expected frame size configuration for the alarm bus

constexpr char ntpServerName[] = "192.168.0.254"; 
constexpr char posixTimezone[] = "SAST-2";

constexpr byte HARDWARE_AUTH_KEY[] = {0x05, 0x03, 0x05, 0x02, 0x04, 0x01};






WiFiClient espClient;           
PubSubClient mqttClient(espClient); 
WiFiServer telnetServer(telnetPort); // Instantiates the server container listening on Port 23
WiFiClient telnetClient;     // Active client instance renamed to match your new standard!


// ====================================================================
// 1. STRUCTS & ENUMS (Always Top Priority)
// ====================================================================






namespace PanelRxProtocol { //From panel
  
  // All Discovery Info ('Di') frame offsets grouped explicitly
  namespace Common {
    constexpr byte SofMarker              = 0x53; // 'S'
    constexpr byte EOFMarker              = 0x64; // 'd'
    constexpr int SofMarkerOffset         = 0;
    constexpr int MsgTypeOffset           = 1;    // Frame identifier position ('R', 'W', etc.)
    constexpr int SequenceNumberOffset    = 2;    // Rolling nonce tracking token position
    constexpr int PayloadLengthOffset     = 3;    // Internal data stream block size indicator
    constexpr int CommandTypeOffset     = 4;    // Primary category marker ('D', 'A', etc.)
    constexpr int CommandCodeOffset       = 5;    // Specific action sub-token marker ('i', 'd', etc.)
    constexpr int HeaderOverhead          = 7;    // SOF + Type + SEQ + LEN + VAL + CHK + EOF
  }
  
  
  namespace DiscoveryFrame {
    constexpr byte MsgType              = 0x52; // 'R' (Read Response)
    constexpr byte CommandType          = 0x44; // 'D'
    constexpr byte CommandCode          = 0x69; // 'i'
    constexpr int StatusByteOffset      = 6;
    constexpr int ProfileTextOffset     = 7;
    constexpr int ProfileTextLen        = 8;
    constexpr int MaxFrameSize          = 18; 
  }
  


  namespace DirectoryProfileFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x70; // 'p'
    constexpr int MaxFrameSize   = 17;   // Confirmed max size based on wire trace: 53 52 02 0A...
    
    // TODO: Map out internal register offsets once wire traces are captured 🚨 INCOMPLETE PROTOCOL DEFINITION:
  }

  namespace DirectorySettingsFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x73; // 's'
    constexpr int MaxFrameSize   = 17;   // Confirmed max size based on wire trace
    
    // TODO: Map out internal register offsets once wire traces are captured 🚨 INCOMPLETE PROTOCOL DEFINITION:
  }

  namespace DirectoryZoneFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x5A; // 'Z'
    constexpr int ZoneIndexOffset = 6;    // Index where the Zone ID byte lives
    constexpr int NameTextOffset  = 7;    // Index where the ASCII text row begins
    constexpr int NameTextLen     = 12;   // Fixed length of the text string slot
    constexpr int MaxFrameSize   = 22;   // Rigid 22-byte wire size limit
  }


  // 📡 HANDSHAKE GENERAL ACKNOWLEDGMENTS ('SH')
  namespace HandshakeStatusFrame {
    constexpr byte MsgType                 = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType             = 0x41; // 'A' (Acknowledgment Category)
    constexpr byte CommandCodeAuthSuccess  = 0x01; // Security token accepted pass
    constexpr byte CommandCodeLogAckSuccess = 0x02; // Log record cleared success
    
    constexpr int MaxFrameSize             = 9;    // S + H + SEQ + LEN + A + Code + VAL + CHK + 'd'
  }



  namespace DataLinkFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x4C; // 'L'
    
    // 🚀 STRUCTURAL PAYLOAD BOUNDARY RULES
    constexpr byte EmptyLength   = 0x03; // Size marker when line is a flat idle pulse
    constexpr int MaxFrameSize   = 64;   // Safe max buffer limit for dense event drops //TBC


//🚨 INCOMPLETE PROTOCOL DEFINITION:


  }
  // 📡 DEVICE READY / KEEP-ALIVE CONFIRMATIONS ('SH' + 'N')
  namespace DeviceReadyIdleFrame {
    constexpr byte MsgType       = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType   = 0x4E; // 'N' (Device Ready Category)
    constexpr byte CommandCode   = 0x05; // Ready confirmation parameter bit
    constexpr int MaxFrameSize   = 9;    // S + H + SEQ + LEN + N + 05 + VAL + CHK + 'd'
  }


  namespace DeviceReadyResponseFrame {
    constexpr byte MsgType         = 0x72; // 'r' (Lowercase 'r' identifies hardware specs)
    constexpr byte CommandType     = 0x44; // 'D'
    constexpr byte CommandCode       = 0x52; // 'R' (Device Ready Response)
    constexpr int MaxFrameSize       = 25;   // Rigid 25-byte wire size limit (7 overhead + 18 payload)
    
    // 🚀 RAW DATA BOUNDARIES
    constexpr int PayloadStartOffset = 6;    // Index where the 16 static profile bytes begin
    constexpr int PayloadTotalBytes  = 16;   // Total block length of the unverified data
//🚨 INCOMPLETE PROTOCOL DEFINITION:

  }




  namespace ZoneStatusFrame {
    constexpr byte MsgType        = 0x52; // 'R' (Read Response)
    constexpr byte CommandType    = 0x53; // 'S'
    constexpr byte CommandCode      = 0x55; // 'U' (Status Update)
    constexpr int MaxFrameSize      = 41;   // Rigid 41-byte wire limit (7 overhead + 34 payload)
    
    // 🚀 THE TRUE DATA OFFSETS
    constexpr int MatrixStartOffset = 6;    // Data streams straight from index 6!
    constexpr int MatrixTotalBytes  = 32;   // 32 continuous bytes mapping 64 zones (e.g low nibble is zone 1 (0x01), high nibble is zone 2 (0x10))
  
  }



  // You can cleanly add other frames to the same file later without making new global namespaces!
  namespace TimeFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType = 0x44; // 'D'
    constexpr byte CommandCode   = 0x64; // 'd'
    constexpr int YearOffset       = 6;
    constexpr int MonthOffset      = 7;
    constexpr int DayOffset        = 8;
    constexpr int MinuteOffset     = 9;
    constexpr int MaxFrameSize     = 12;
  }

}











// ============================================================================
// 📤 OUTBOUND PROTOCOL CONFIGURATION (GATEWAY -> PANEL)
// ============================================================================
namespace PanelTxProtocol {
  
  // 🌍 UNIVERSAL BUS LAWS: Applies to absolutely every packet transmitted on the wire
  namespace Common {
    constexpr byte SofMarker              = 0x53; // 'S'
    constexpr byte EOFMarker              = 0x64; // 'd'
    constexpr int SofMarkerOffset         = 0;
    constexpr int MsgTypeOffset           = 1;    // Frame identifier position ('R', 'W', etc.)
    constexpr int SequenceNumberOffset    = 2;    // Rolling nonce tracking token position
    constexpr int PayloadLengthOffset     = 3;    // Internal data stream block size indicator
    constexpr int CommandTypeOffset       = 4;    // Primary category marker ('D', 'A', etc.)
    constexpr int CommandCodeOffset       = 5;    // Specific action sub-token marker ('i', 'd', etc.)
    
    constexpr int HeaderOverhead          = 7;    // SOF + Type + SEQ + LEN + VAL + CHK + 0x64
  }
  
  namespace DeviceInquiryFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x69; // 'i'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + i + VAL + CHK + 'd'
  }


  namespace DataLinkInitiationFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x4C; // 'L'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + L + VAL + CHK + 'd'
  }



  namespace DeviceReadyInitiationFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x52; // 'R'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + R + VAL + CHK + 'd'
  }


  namespace AuthChallengeFrame {
    constexpr byte MsgType       = 0x43; // 'C' (Challenge Format)
    constexpr byte CommandType   = 0x41; // 'A'
    constexpr byte CommandCode   = 0x53; // 'S' (Authentication Seed)
    constexpr byte PayloadLength = 0x08; // 2 token bytes + 6 key bytes = 8 payload bytes
    constexpr int KeyStartOffset = 6;    // Index where the 6-byte cryptographic key payload begins
    constexpr int KeyLen         = 6;    // Fixed character count of the hardware signature key
    constexpr int TotalFrameSize = 15;   // S + C + SEQ + LEN + A + S + 6 Key Bytes + VAL + CHK + 'd'
  }



  namespace DirectoryPageRequestFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x70; // 'p'
    constexpr byte PayloadLength = 0x03; // 2 token bytes + 1 page index byte = 3 payload bytes
    constexpr int PageIndexOffset = 6;   // Index where the target block page byte is injected
    constexpr int TotalFrameSize  = 10;  // S + R + SEQ + LEN + D + p + Index + VAL + CHK + 'd'
  }





  namespace ZonePageRequestFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x5A; // 'Z'
    constexpr byte PayloadLength = 0x03;
    constexpr int PageIndexOffset = 6;   
    constexpr int TotalFrameSize  = 10;  // S + R + SEQ + LEN + D + Z + Index + VAL + CHK + 'd'
  }



  namespace SettingsPageRequestFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x73; // 's'
    constexpr byte PayloadLength = 0x03; // 2 token bytes + 1 settings index byte = 3 payload bytes
    
    constexpr int PageIndexOffset = 6;   // Index where the target settings page byte is injected
    constexpr int TotalFrameSize  = 10;  // S + R + SEQ + LEN + D + s + Index + VAL + CHK + 'd'
  }



  // ⏰ DATE/CLOCK TIME SYNC QUERY ('R' + 'D' + 'd')
  namespace TimeSyncQueryFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x64; // 'd'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + d + VAL + CHK + 'd'
  }


  // ⏰ DATE/CLOCK TIME UPDATE WRITE ('W' + 'D' + 'T')
  namespace TimeUpdateWriteFrame {
    constexpr byte MsgType       = 0x57; // 'W' (Write Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x54; // 'T' (Date/Time Write)
    constexpr byte PayloadLength = 0x08; // 2 token bytes + 6 calendar bytes = 8 payload bytes
    constexpr int YearOffset     = 6;
    constexpr int MonthOffset    = 7;
    constexpr int DayOffset      = 8;
    constexpr int HourOffset     = 9;
    constexpr int MinuteOffset   = 10;
    constexpr int SecondOffset   = 11;
    
    constexpr int TotalFrameSize = 15;   // S + W + SEQ + LEN + D + T + 6 Time Bytes + VAL + CHK + 'd'
  }

  namespace ArmCommandFrame {
    constexpr byte MsgType        = 0x57; // 'W' (Write Request)
    constexpr byte CommandType    = 0x41; // 'A'
    constexpr byte CommandCode      = 0x41; // 'A'
    constexpr byte PayloadLength    = 0x0A; // Exactly 10 payload data bytes follow
    constexpr int PinStartOffset    = 6;    // Index where the 6-byte scrambled PIN block begins
    constexpr int PartitionOffset   = 12;   // Index for the partition target parameter byte
    constexpr int ModeByteOffset    = 13;   // Index for the armed state profile configuration byte
    
    constexpr int TotalFrameSize    = 17;   // S + W + SEQ + LEN + A + A + 6 PIN + Part + Mode + VAL + CHK + 'd'
  }


  namespace LogAckFrame {
    constexpr byte MsgType       = 0x57; // 'W' (Write Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x4C; // 'L'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + W + SEQ + LEN + D + L + VAL + CHK + 'd'
  }


  namespace RequestAuthFrame {
    constexpr byte MsgType       = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType   = 0x41; // 'A' (Authorization Category)
    constexpr byte CommandCode   = 0x01; // Request parameter bit
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + H + SEQ + LEN + A + 01 + VAL + CHK + 'd'
  }


  namespace BypassCommandFrame {
    constexpr byte MsgType        = 0x57; // 'W' (Write Request)
    constexpr byte CommandType    = 0x41; // 'A'
    constexpr byte CommandCode      = 0x42; // 'B' (Bypass Allocation)
    constexpr byte PayloadLength    = 0x0A; // Exactly 10 payload data bytes follow
    
    // DATA LAYER COMPONENT OFFSETS
    constexpr int PinStartOffset    = 6;    // Index where the 6-byte scrambled PIN block begins
    constexpr int ZoneOffset        = 12;   // Index for the zone target parameter byte
    constexpr int ActionOffset      = 13;   // Index for the bypass true/false execution flag
    
    constexpr int TotalFrameSize    = 17;   // S + W + SEQ + LEN + A + B + 6 PIN + Zone + Action + VAL + CHK + 'd'
  }











}








struct PanelDiscoveryInfo {
  byte sequenceNumber;
  byte dataLength;
  byte statusByte;          
  char modelProfileCode[9]; 
};




struct PanelDateTime {
  byte year;
  byte month;
  byte day;
  byte minute;
  bool isValid; // 5 bytes of total static stack storage space!
};





struct PanelDirectoryPage {
  int pageIndex;
  int sequenceNumber;
  int rawLength;
  byte payloadBytes[8];
  String hexVisualization;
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
  PANEL_RESP_DEVICE_PROFILE_RECEIVED,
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
unsigned long lastFrameSentTime = 0;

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
constexpr unsigned long panelClockCheckIntervalMs = 5*60000;



// State Flag: Has the ESP successfully fetched internet time at least once since boot?
bool localClockHasFirstSync = false; 

// Timing trackers for our background sync schedules
unsigned long lastNtpAttemptTime = 0;
unsigned long ntpIntervalMs = 60000; // Starts at 60 seconds and increases once set

// SoftwareSerial Instance
// NOTE: Since your ESP is the master, we only need ONE SoftwareSerial instance 
// configured to handle RX on fromPanelPin and TX on toPanelPin!
SoftwareSerial panelBusSerial;

// Non-blocking serial frame accumulator buffers
unsigned long lastByteReceivedTime = 0;
constexpr unsigned long frameTimeoutMs = 5; // 5ms silence marks the end of a transmission

// Heartbeat interval timing variables
unsigned long lastHeartbeatTime = 0;
constexpr unsigned long heartbeatIntervalMs = 1000; // Drive bus check every 1 second
constexpr unsigned long lockTimeoutMs = 100;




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
  panelEngineStateMachine(now);
}


void initHardwarePins() {
  pinMode(fromPanelPin, INPUT);
  pinMode(toPanelPin, OUTPUT);
}



void initWiFiNetwork() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password); 
}


void initOTAService() {
  ArduinoOTA.setHostname(otaName);
  ArduinoOTA.begin();
}


void initTelnetServer() {
  telnetServer.begin();
  telnetServer.setNoDelay(true); // Disable Nagle's algorithm for instant streaming response
}


void initPanelBusSerial() {
  panelBusSerial.begin(19200, SWSERIAL_8N1, fromPanelPin, toPanelPin, false, 256);
}





void initTimeSyncService() {
  setenv("TZ", posixTimezone, 1); 
  tzset();
  timeClient.begin();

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






void panelEngineUpdateTimeSyncSchedule() {
  unsigned long now = millis();

  if (!localClockHasFirstSync) {
    return;
  }

  if (waitingForPanelResponse) {
    return;
  }

  if (now - lastPanelClockCheckTime >= panelClockCheckIntervalMs) {
    lastPanelClockCheckTime = now;
    toPanelSendTimeSyncQuery();
  }
}



void panelEngineCheckInboundTraffic(unsigned long now) {
  byte temporaryRxStorage[PANEL_RX_BUFFER_SIZE];
  int freshBytesCount = fromPanelReceiveData(temporaryRxStorage, PANEL_RX_BUFFER_SIZE);

  for (int i = 0; i < freshBytesCount; i++) {
    if (rxIndex < PANEL_RX_BUFFER_SIZE) {
      rxBuffer[rxIndex] = temporaryRxStorage[i];
      rxIndex++;
    }
    lastByteReceivedTime = now; // Mark the exact microsecond the bus was last electrically active
  }
  
  // 3. Silent Line Timeout Check: Process data if the bus goes completely quiet for 5ms
  if (rxIndex > 0 && (now - lastByteReceivedTime > frameTimeoutMs)) {
    utilLogRawFrame("<-- fromPANEL: ", rxBuffer, rxIndex);
    fromPanelProcessFrame(rxBuffer, rxIndex);
    rxIndex = 0; // Wipe the pointer index clear immediately for the next hardware frame capture
  }
}



void panelEngineMaintainInterlock(unsigned long now) {
  if (!waitingForPanelResponse) return;
  
  if (currentSystemState == STATE_BOOT_DISCOVERY) {
    if (now - lastFrameSentTime >= discoveryIntervalMs) {
      waitingForPanelResponse = false;
      return;
    }
  } 
  if (now - lastFrameSentTime >= lockTimeoutMs) {
    waitingForPanelResponse = false;
  }

}



void panelEngineHandleZoneSync() {
  if (zonePageSyncComplete) {
    currentSystemState = STATE_RUNNING_HEARTBEAT; 
    syncBlockPageIndex = 0x00;
    toTelnetClientSendLog("BOOT ENGINE: Zone Text Sync Complete (Pages 00-3F processed). Moving to STATE_RUNNING_HEARTBEAT!");
    return;
  }
  if (waitingForPanelResponse) return;

  if (zoneSyncNeedsAuthNext) {
    toPanelSendAuthChallenge();
    zoneSyncNeedsAuthNext = false; 
    return;
  } 

  toPanelRequestZonePage();
  zoneSyncNeedsAuthNext = true;

}




void panelEngineHandleDirectorySync() {
  if (directoryPageSyncComplete) {
    currentSystemState = STATE_SYNC_SETTINGS; 
    syncBlockPageIndex = 0x00; // Reset pointer cleanly for the next sync phase
    toTelnetClientSendLog("BOOT ENGINE: Directory Profile Sync Complete (Pages 0-7 loaded). Moving to STATE_SYNC_SETTINGS.");
    return;
  }
  if (waitingForPanelResponse) return;
  toPanelRequestDirectoryPage();
}




void panelEngineHandleSettingsSync() {
  if (settingsPageSyncComplete) {
    currentSystemState = STATE_SYNC_ZONES; 
    syncBlockPageIndex = 0x00; 
    toTelnetClientSendLog("BOOT ENGINE: Settings Sync Complete (Pages 0-3 processed). Moving to STATE_SYNC_ZONES.");
    return;
  }
  if (waitingForPanelResponse) return;
  toPanelRequestSettingsPage();
}


void panelEngineHandleHeartbeat(unsigned long now) {
  if (waitingForPanelResponse) return;
  if (now - lastHeartbeatTime >= heartbeatIntervalMs) {
    lastHeartbeatTime = now;

    if (!sendDeviceReadyNext) {
      toPanelSendDataLinkInitiation();   // Call DL sender function
      sendDeviceReadyNext = true;        // Toggle gate for the next cycle
      return;
    }
    if (sendDeviceReadyNext) {
      toPanelSendDeviceReadyInitiation(); // Call DR sender function
      sendDeviceReadyNext = false;       // Toggle gate for the next cycle
      return;
    }
  }
}






/**
 * PLACEHOLDER STUB: Handles session teardown procedures.
 * TODO: Implement raw disconnect transmission sequences.
 */
void panelEngineExecuteTeardown() {
 
}


void panelEngineHandleDiscovery(unsigned long now) {
  if (now - lastHeartbeatTime >= discoveryIntervalMs) {
    lastHeartbeatTime = now;
    toPanelSendDeviceInquiry();
  }
}


void panelEngineAdvanceSequence() {
  globalHyypSequence = (globalHyypSequence + 1) & 0x0F;
}







int fromPanelReceiveData(byte* temporaryBuffer, int maxBufferSize) {
  if (temporaryBuffer == NULL || maxBufferSize <= 0) {
    return 0;
  }
  int bytesReadCount = 0;
  while (panelBusSerial.available() > 0) {
    if (bytesReadCount >= maxBufferSize) {
      break; 
    }

    int rawByteValue = panelBusSerial.read();
    if (rawByteValue != -1) {
      temporaryBuffer[bytesReadCount] = (byte)rawByteValue;
      bytesReadCount++;
    }
  }
  return bytesReadCount;
}



void panelEngineWaitForResponse() {
  unsigned long waitTimerStart = millis();
  while (waitingForPanelResponse) {
    yield();
    unsigned long now = millis();
    panelEngineCheckInboundTraffic(now); 
    if (now - waitTimerStart > TRANSMIT_QUEUE_TIMEOUT) {
      break; 
    }
  }
}



void panelEngineWaitForAuth() {
  unsigned long waitTimerStart = millis();
  while (currentSystemState == STATE_NEED_AUTH) {
    yield();
    unsigned long now = millis();
    panelEngineCheckInboundTraffic(now); 
    if (now - waitTimerStart > AUTH_TIMEOUT) {
      currentSystemState = STATE_RUNNING_HEARTBEAT;
      break; 
    }
  }
}







 void fromPanelProcessFrame(const byte* buffer, int length) {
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
        toTelnetClientSendLog("fromPANEL: 18-byte 'Di' hardware profile frame ingested successfully!");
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








PanelResponseType fromPanelDecodeResponse(const byte* incomingBuffer, int incomingLength) {
  // 1. Structural Validation Guard
  if (!utilIsIncomingFrameValid(incomingBuffer, incomingLength)) {
    return PANEL_RESP_INVALID_OR_CORRUPT;
  }
  
  // 2. Local evaluation variables matched to updated namespace offsets
  byte msgType     = incomingBuffer[PanelRxProtocol::Common::MsgTypeOffset];
  byte commandType = incomingBuffer[PanelRxProtocol::Common::CommandTypeOffset];
  byte commandCode = incomingBuffer[PanelRxProtocol::Common::CommandCodeOffset];
  byte payLoadLength  = incomingBuffer[PanelRxProtocol::Common::PayloadLengthOffset];



  // Match 'D' 'i' -> Panel responded to our Boot Discovery Inquiry!
  if (commandType == PanelRxProtocol::DiscoveryFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoveryFrame::CommandCode) {
    return PANEL_RESP_PANEL_FOUND;
  }

  // Match 'R' + 'D' + 'p' -> Panel responded with Directory Profile Page Data
  if (msgType == PanelRxProtocol::DirectoryProfileFrame::MsgType &&
      commandType == PanelRxProtocol::DirectoryProfileFrame::CommandType && 
      commandCode == PanelRxProtocol::DirectoryProfileFrame::CommandCode) {
    return PANEL_RESP_DIRECTORY_DATA_RECEIVED;
  }


  // CORRECTED CONFIGURATION STEP: Match 'R' + 'D' + 's' -> Panel Settings Directory Page
  if (msgType == PanelRxProtocol::DirectorySettingsFrame::MsgType &&
      commandType == PanelRxProtocol::DirectorySettingsFrame::CommandType && 
      commandCode == PanelRxProtocol::DirectorySettingsFrame::CommandCode) {
    return PANEL_RESP_SETTINGS_DATA_RECEIVED;
  }


  // Match 'D' 'd' -> Panel responded with its internal Date/Time values
  if (commandType == PanelRxProtocol::TimeFrame::CommandType && 
      commandCode == PanelRxProtocol::TimeFrame::CommandCode) {
    return PANEL_RESP_TIME_DATA_RECEIVED;
  }

  // CORRECTED CONFIGURATION STEP: Match 'R' + 'D' + 'Z' -> Panel Zone Names Text Directory Page
  if (msgType == PanelRxProtocol::DirectoryZoneFrame::MsgType &&
      commandType == PanelRxProtocol::DirectoryZoneFrame::CommandType && 
      commandCode == PanelRxProtocol::DirectoryZoneFrame::CommandCode) {
    return PANEL_RESP_ZONE_TEXT_RECEIVED;
  }




  // Match 'H' + 'A' -> Handshake General Acknowledgment Frame
  if (msgType == PanelRxProtocol::HandshakeStatusFrame::MsgType &&
      commandType == PanelRxProtocol::HandshakeStatusFrame::CommandType) {
    
    // Evaluate the specific command code from the offset index slot
    if (commandCode == PanelRxProtocol::HandshakeStatusFrame::CommandCodeAuthSuccess) {
      toTelnetClientSendLog("PARSER: Security token accepted (0x01)!");
      return PANEL_RESP_AUTH_SUCCESS; 
    } 
    if (commandCode == PanelRxProtocol::HandshakeStatusFrame::CommandCodeLogAckSuccess) {
      toTelnetClientSendLog("PARSER: Log record cleared successfully (0x02)!");
      return PANEL_RESP_LOG_ACK_SUCCESS;
    } 
     
    toTelnetClientSendLog("PARSER: Warning - Unhandled status parameter code received.");
    return PANEL_RESP_UNKNOWN_REJECTION; 
    
  }


  // Match 'R' + 'D' + 'L' -> Panel responded to our Data Link Handshake
  if (msgType == PanelRxProtocol::DataLinkFrame::MsgType &&
      commandType == PanelRxProtocol::DataLinkFrame::CommandType && 
      commandCode == PanelRxProtocol::DataLinkFrame::CommandCode) {
    
    if (payLoadLength == PanelRxProtocol::DataLinkFrame::EmptyLength) {
      return PANEL_RESP_STATUS_NORMAL; // Standard empty heartbeat pulse
    } 
    
    if (payLoadLength > PanelRxProtocol::DataLinkFrame::EmptyLength) {

      return PANEL_RESP_STATUS_ALERT_EVENT; // Contains live event data!
    } 
    
    return PANEL_RESP_STATUS_MALFORMED;
  }



  // Match 'H' + 'N' + 0x05 -> Panel responded to our Device Ready Check with a keep-alive
  if (msgType == PanelRxProtocol::DeviceReadyIdleFrame::MsgType &&
      commandType == PanelRxProtocol::DeviceReadyIdleFrame::CommandType && 
      commandCode == PanelRxProtocol::DeviceReadyIdleFrame::CommandCode) {
    
    return PANEL_RESP_NO_EVENTS_PENDING;
  }

  // Match 'r' + 'D' + 'R' -> Panel responded with active hardware specs data
  if (msgType == PanelRxProtocol::DeviceReadyResponseFrame::MsgType &&
      commandType == PanelRxProtocol::DeviceReadyResponseFrame::CommandType && 
      commandCode == PanelRxProtocol::DeviceReadyResponseFrame::CommandCode) {
    
    return PANEL_RESP_DEVICE_PROFILE_RECEIVED;
  }


  // Match 'R' + 'S' + 'U' -> Panel responded with Zone Status Update Page Data
  if (msgType == PanelRxProtocol::ZoneStatusFrame::MsgType &&
      commandType == PanelRxProtocol::ZoneStatusFrame::CommandType && 
      commandCode == PanelRxProtocol::ZoneStatusFrame::CommandCode) {
    
    return PANEL_RESP_ZONE_STATUS_RECEIVED;
  }


  // Match 'S' 'N' (0x53, 0x4E) -> Partition Status (Armed & Alarm States)
 // if (headerChar1 == 0x53 && headerChar2 == 0x4E) {
 //   return PANEL_RESP_PARTITION_STATUS_RECEIVED;
 // }

  return PANEL_RESP_UNKNOWN_TYPE; 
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

  if (terminalInput.startsWith("send_frame ")) {
    // Slice out everything following the "send_frame " command word string index
    String hexPayload = terminalInput.substring(11);
    toTelnetClientSendLog("fromTELNET: Forwarding raw payload to bus injection processor...");
    toPanelSendRawFrame(hexPayload);
    return;
  }  


  if (terminalInput == "bypass_1") {
    // Slice out everything following the "send_frame " command word string index
    String hexPayload = terminalInput.substring(12);
    toTelnetClientSendLog("Bypassing 1");
    toPanelSendBypassCommand(1, true, "3580");
    return;
  }

  if (terminalInput == "arm_1") {
    // Slice out everything following the "send_frame " command word string index
    String hexPayload = terminalInput.substring(12);
    toTelnetClientSendLog("Arming");
     toPanelSendArmCommand(1, true, true, 1, "3580");
   

    return;
  }  

  if (terminalInput == "disarm_1") {
    // Slice out everything following the "send_frame " command word string index
    String hexPayload = terminalInput.substring(12);
    toTelnetClientSendLog("Disarming");
     toPanelSendArmCommand(1, false, false, 1, "3580");
    return;
  }  

}
















void toPanelSendDeviceInquiry() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DeviceInquiryFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DeviceInquiryFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DeviceInquiryFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DeviceInquiryFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendDataLinkInitiation() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DataLinkInitiationFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DataLinkInitiationFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DataLinkInitiationFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DataLinkInitiationFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}



void toPanelSendDeviceReadyInitiation() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];
  
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DeviceReadyInitiationFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DeviceReadyInitiationFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DeviceReadyInitiationFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DeviceReadyInitiationFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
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

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::AuthChallengeFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::AuthChallengeFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::AuthChallengeFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::AuthChallengeFrame::CommandCode;

  for (int i = 0; i < PanelTxProtocol::AuthChallengeFrame::KeyLen; i++) {
    txBuffer[PanelTxProtocol::AuthChallengeFrame::KeyStartOffset + i] = HARDWARE_AUTH_KEY[i];
  }

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}






void toPanelRequestDirectoryPage() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE]; // Flat stack allocation with zero overhead

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DirectoryPageRequestFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DirectoryPageRequestFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DirectoryPageRequestFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DirectoryPageRequestFrame::CommandCode;
  txBuffer[PanelTxProtocol::DirectoryPageRequestFrame::PageIndexOffset] = syncBlockPageIndex;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}








void toPanelRequestZonePage() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::ZonePageRequestFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::ZonePageRequestFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::ZonePageRequestFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::ZonePageRequestFrame::CommandCode;
  txBuffer[PanelTxProtocol::ZonePageRequestFrame::PageIndexOffset] = syncBlockPageIndex;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}





void toPanelRequestSettingsPage() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE]; // Flat stack allocation with zero overhead

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::SettingsPageRequestFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::SettingsPageRequestFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::SettingsPageRequestFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::SettingsPageRequestFrame::CommandCode;
  txBuffer[PanelTxProtocol::SettingsPageRequestFrame::PageIndexOffset] = syncBlockPageIndex;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}



void toPanelSendTimeSyncQuery() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE]; // Flat stack allocation with zero overhead

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::TimeSyncQueryFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::TimeSyncQueryFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::TimeSyncQueryFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::TimeSyncQueryFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}





void toPanelSendTimeUpdate() {
  toPanelQueueAuthChallenge();

  byte txBuffer[PANEL_TX_BUFFER_SIZE]; // Flat stack allocation with zero overhead
  time_t nowSeconds;
  time(&nowSeconds);
  struct tm *timeStructure = localtime(&nowSeconds);

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::TimeUpdateWriteFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::TimeUpdateWriteFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::TimeUpdateWriteFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::TimeUpdateWriteFrame::CommandCode;
  txBuffer[PanelTxProtocol::TimeUpdateWriteFrame::YearOffset]   = timeStructure->tm_year - 100;
  txBuffer[PanelTxProtocol::TimeUpdateWriteFrame::MonthOffset]  = timeStructure->tm_mon + 1;
  txBuffer[PanelTxProtocol::TimeUpdateWriteFrame::DayOffset]    = timeStructure->tm_mday;
  txBuffer[PanelTxProtocol::TimeUpdateWriteFrame::HourOffset]   = timeStructure->tm_hour;
  txBuffer[PanelTxProtocol::TimeUpdateWriteFrame::MinuteOffset] = timeStructure->tm_min;
  txBuffer[PanelTxProtocol::TimeUpdateWriteFrame::SecondOffset] = timeStructure->tm_sec;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendLogAck() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::LogAckFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::LogAckFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::LogAckFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::LogAckFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}



void toPanelSendRequestAuth() {
  byte txBuffer[PANEL_TX_BUFFER_SIZE];

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::RequestAuthFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::RequestAuthFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::RequestAuthFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::RequestAuthFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}




/**
 * Assembles and dispatches an explicit Arm/Disarm command.
 * Natively supports explicit Away vs Stay toggles with robust profile safeguards.
 */
void toPanelSendArmCommand(int partitionNum, bool setArm, bool stayArm, int stayProfileNum, const char* rawPin) {
  if (rawPin == NULL) {
    return;
  }

  toPanelQueueAuthChallenge();

  byte txBuffer[PANEL_TX_BUFFER_SIZE];

  // 1. Pack the structural frame envelope from your Tx protocol rules
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::ArmCommandFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::ArmCommandFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::ArmCommandFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::ArmCommandFrame::CommandCode;

  // 2. Inject Partition Target Register Parameter (0-indexed translation)
  txBuffer[PanelTxProtocol::ArmCommandFrame::PartitionOffset] = partitionNum - 1;

  // 3. Compute the verified hardware mode byte layout from the wire logs
  byte modeByte = 0x00;

  if (setArm) {
    if (!stayArm) {
      modeByte = 0x01; // 🟢 Verified Away Arm
    } else {
      // 🟢 Verified Stay Arm: Uses direct 1-indexed profile shifting
      int safeProfile = stayProfileNum;
      if (safeProfile < 1 || safeProfile > 4) {
        safeProfile = 1; // Fallback safeguard
      }

      modeByte = (safeProfile << 4) | 0x02;
    }
  }

  txBuffer[PanelTxProtocol::ArmCommandFrame::ModeByteOffset] = modeByte;

  // 4. Execute the dynamic PIN scrambling utility straight into the buffer targets
  utilScramblePin(txBuffer, PanelTxProtocol::ArmCommandFrame::PinStartOffset, rawPin);

  // 5. Finalize signatures and stream across the wire
  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}













void toPanelSendBypassCommand(int zoneNum, bool setBypass, const char* rawPin) {
  if (rawPin == NULL) return;

  toPanelQueueAuthChallenge();

  byte txBuffer[PANEL_TX_BUFFER_SIZE]; // Light stack space allocation with zero overhead
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::BypassCommandFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::BypassCommandFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::BypassCommandFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::BypassCommandFrame::CommandCode;
  txBuffer[PanelTxProtocol::BypassCommandFrame::ZoneOffset] = zoneNum - 1;
  txBuffer[PanelTxProtocol::BypassCommandFrame::ActionOffset] = setBypass ? 0x01 : 0x00;
  utilScramblePin(txBuffer, PanelTxProtocol::BypassCommandFrame::PinStartOffset, rawPin);



  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}









void toPanelSendData(byte* txBuffer, int finalFrameSize) {

  if (txBuffer == NULL) return;
  if (finalFrameSize < 0) {
    finalFrameSize = utilCalculateFrameSize(txBuffer);
  }
  if (finalFrameSize <= 0) return;
  panelEngineWaitForResponse();

  utilLogRawFrame("--> toPANEL: ", txBuffer, finalFrameSize);
  panelBusSerial.write(txBuffer, finalFrameSize);

  if (txBuffer[0] == 0x53) { 
    waitingForPanelResponse = true;
  }
  lastFrameSentTime = millis();
}

/**
 * Accepts a raw space-separated hex string, parses it into an explicit byte array,
 * and hands it over to the interlock transmission engine.
 */
void toPanelSendRawFrame(String hexString) {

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









/**
 * Accepts a raw source PIN text string, applies a 6-digit zero-pad, and executes
 * the structural IDS x64 permutation scrambling matrix straight into the target buffer.
 */
void utilScramblePin(byte* targetBuffer, int startOffset, const char* rawPin) {
  if (targetBuffer == NULL || rawPin == NULL) return;

  // 1. Initialize a flat 6-digit fallback pad with safe '0' ASCII characters
  char paddedPin[6] = {'0', '0', '0', '0', '0', '0'};
  int rawLen = strlen(rawPin);
  
  // 2. Safe array bounds copy to avoid buffer overrun exploits
  for (int i = 0; i < 6; i++) {
    if (i < rawLen) {
      paddedPin[i] = rawPin[i];
    }
  }

  // 3. Apply the hardware permutation matrix directly into the target transmission buffer slots
  targetBuffer[startOffset + 0] = paddedPin[4]; // Output 0 <- Input 4
  targetBuffer[startOffset + 1] = paddedPin[2]; // Output 1 <- Input 2
  targetBuffer[startOffset + 2] = paddedPin[1]; // Output 2 <- Input 1
  targetBuffer[startOffset + 3] = paddedPin[5]; // Output 3 <- Input 5
  targetBuffer[startOffset + 4] = paddedPin[3]; // Output 4 <- Input 3
  targetBuffer[startOffset + 5] = paddedPin[0]; // Output 5 <- Input 0
}









void toTelnetClientSendLog(const String& coreMessage) {
  if (!telnetClient || !telnetClient.connected()) {
    return;
  }

  // Print a tight log row using fast native appends (No heavy double \r\n padding)
  telnetClient.println(coreMessage);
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
  
  if (buffer == NULL || length <= 0 || length > PanelRxProtocol::DiscoveryFrame::MaxFrameSize) {
    memset(&info, 0, sizeof(info));
    return info;
  }
  
  // 1. Extract fields using the universal common denominators
  info.sequenceNumber = buffer[PanelRxProtocol::Common::SequenceNumberOffset];
  info.dataLength     = buffer[PanelRxProtocol::Common::PayloadLengthOffset];
  
  // 2. Extract fields using the unique frame specifications
  info.statusByte     = buffer[PanelRxProtocol::DiscoveryFrame::StatusByteOffset]; 

  for (int i = 0; i < PanelRxProtocol::DiscoveryFrame::ProfileTextLen; i++) {
    info.modelProfileCode[i] = (char)buffer[PanelRxProtocol::DiscoveryFrame::ProfileTextOffset + i];
  }
  info.modelProfileCode[PanelRxProtocol::DiscoveryFrame::ProfileTextLen] = '\0';

  return info;
}










//It seems like PIN isn't required
bool preparePinSubmission(byte* FrameBuffer, byte currentSequenceID, const char* pin) {
  // Ensure the sequence ID is strictly clamped between 0 and 15


  // --- Header Assembly ---
  FrameBuffer[0] = 0x53; // Start of Frame ('S')
  FrameBuffer[1] = 0x52; // Message Type ('R')

  FrameBuffer[3] = 0x08; // Data Length (8 payload bytes follow)
  FrameBuffer[4] = 0x44; // 'D'
  FrameBuffer[5] = 0x75; // 'u' (PIN command)
  
  // --- PIN Copy & Left Alignment Loop ---
  int pinLen = strlen(pin);
  int pinAsciiSum = 0;

  for (int i = 0; i < 6; i++) {
    if (i < pinLen) {
      FrameBuffer[6 + i] = pin[i];
    } else {
      FrameBuffer[6 + i] = '0'; // Trailing zero padding ('0' = 0x30)
    }
    // Accumulate the raw ASCII byte values for the validation step
    pinAsciiSum += FrameBuffer[6 + i];
  }
  
  utilFinaliseFrame(FrameBuffer);
  return true;
}











/**
 * Utility helper that assembles a beautifully formatted HEX trace row 
 * and streams it directly to the active Telnet client terminal interface.
 */
void utilLogRawFrame(const String& direction, const byte* frame, int frameSize) {
  if (frame == NULL || frameSize <= 0 || !telnetClient || !telnetClient.connected()) {
    return;
  }

  // 1. Build the visual payload logging row
  String hexLog = direction; // Starts with your custom direction identifier
  
  for (int i = 0; i < frameSize; i++) {
    if (frame[i] < 0x10) {
      hexLog += "0"; // Force leading zero padding for single-digit hex tokens
    }
    hexLog += String(frame[i], HEX) + " ";
  }
  
  // 2. Make the hex rows uniform and uppercase for easier scanning
  hexLog.toUpperCase();
  
  // 3. Stream the finalized text row straight out to your network port
  toTelnetClientSendLog(hexLog);
}










void utilGenerateChecksumSWA(byte* frame) { //🚨🚨🚨🚨🚨 This function isn't correct. There are times which it doesn't generate the correct checksum
  if (frame == NULL) {
    return;
  }

  int seq                = frame[PanelTxProtocol::Common::SequenceNumberOffset];
  int payloadLenWithCmds = frame[PanelTxProtocol::Common::PayloadLengthOffset]; // = 10 (MSG+CMD+8 data bytes)

  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex  = frameSize - 1;
  int chkIndex  = frameSize - 2;
  int valIndex  = frameSize - 3;

  // --- VAL (unchanged) ---
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }
  byte val = (byte)((totalSum - 0x51) & 0xFF);

  // --- CHK ---
  // Weighted sum now spans MSG + CMD + all DATA bytes (indices 4..13),
  // NOT just the data portion. This matters because MSG/CMD can vary
  // (e.g. 'A''B' vs 'A''A') and must be included, not folded into a constant.
  int payloadScore = 0;
  int scoreLen     = payloadLenWithCmds; // 10
  
  for (int i = 0; i < scoreLen; i++) {
    byte b     = frame[PanelTxProtocol::Common::CommandTypeOffset + i]; 
    int digit  = b - 0x30;
    int weight = scoreLen - i;
    payloadScore += (digit * weight);
  }

  const int CHK_CONST  = 0x38; 
  const int SEQ_WEIGHT = 12;   

  int rawChecksum = payloadScore + CHK_CONST + (seq * SEQ_WEIGHT);

  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)rawChecksum;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; 
}





















void utilGenerateChecksumSRDi(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract the sequence counter from its fixed header index
  byte seq = frame[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 sits exactly 2 slots before EOF

  // 3. Mathematical Calculations clamped cleanly to 8-bit bounds
  byte val = (0x02 + seq) & 0xFF;
  byte chk = (0x93 + (0x04 * seq)) & 0xFF;

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; // Trailer byte ('d')
}





void utilGenerateChecksumSCAS(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract variables directly from their fixed header indices
  byte seq = frame[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 sits exactly 2 slots before EOF

  // 3. Mathematical Calculations (with explicit 16-bit carry tracking)
  uint16_t sum1 = 0xF3 + seq;
  byte val = (sum1 + (sum1 >> 8)) & 0xFF;

  uint16_t sum2 = 0xCD + (seq * 0x0A);
  byte chk = (sum2 & 0xFF) + (sum2 >> 8); // Carry reinjection line

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; // Ensures the 'eof' byte is locked at the tail end
}


void utilGenerateChecksumSRDu(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract variables from the fixed header slots
  int seq    = frame[2];
  int payloadLenWithCmds  = frame[3];
  int payloadDataLenOnly = payloadLenWithCmds - 2;

  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // --- Calculate 'val' ---
  // Sum every single byte starting from index 0 right up to the doorstep of valIndex!
  // This avoids reading any old leftover ghost buffer data sitting in trailing registers.
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }
  
  // Apply the subtraction constraint
  byte val = (byte)((totalSum - 0x51) & 0xFF);


  int payloadScore = 0;
  int payloadStartIndex = 6;

  
  for (int i = 0; i < payloadDataLenOnly; i++) {
    byte b = frame[payloadStartIndex + i];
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
  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; // Trailer byte ('d')
}


void utilGenerateChecksumSRDR(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = frame[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // 3. Mathematical Calculations clamped cleanly to 8-bit bounds
  byte val = (0xEA + seq) & 0xFF;
  byte chk = (0x7C + 0x04 * seq) & 0xFF;

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; // Trailer byte ('d')
}



void utilGenerateChecksumSRDL(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = frame[2];

  // 2. DYNAMIC PROTOCOL SIZING
  // Automatically calculates total frame size based on the length property at index 3
  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // 3. Mathematical Calculations clamped cleanly to 8-bit bounds
  byte val = (0xE4 + seq) & 0xFF;
  byte chk = (0x76 + (0x04 * seq)) & 0xFF;

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; // Trailer byte ('d') safely sealing the true end of the frame
}




void utilGenerateChecksumSRDd(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract variables into clean native integer trackers
  int seq = frame[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF

  // 3. Mathematical Calculations (tracking potential 16-bit carry overflows)
  int sum1 = 0xFC + seq;
  byte val = (byte)((sum1 + (sum1 >> 8)) & 0xFF);

  byte chk = (byte)((0x8E + (seq * 0x04)) & 0xFF);

  // 4. In-Place Writing (Modifying the original buffer slots dynamically)
  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; // Trailer byte ('d') safely sealing the exact end of the frame
}





void utilGenerateChecksumWDT(byte* frame) {
  if (frame == NULL) return;

  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1; 
  int chkIndex = frameSize - 2; 
  int valIndex = frameSize - 3; 

  // 1. Accumulate the running additive sum for VAL
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }
  byte val = (byte)(totalSum - 0x52);


  int weightedSum = 0;
  for (int i = 1; i < valIndex; i++) {
    int weight = valIndex - i;      // descending: valIndex-1, valIndex-2, ..., 1
    weightedSum += frame[i] * weight;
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

  frame[valIndex] = val;
  frame[chkIndex] = chk;

  // 3. Seal the frame container
  frame[eofIndex] = 0x64; 
}



void utilGenerateChecksumSRDpsZ(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract variables into clean native integer trackers
  int seq = frame[2];
  int cmdByte    = frame[5]; // Index 5 holds your 'p' (0x70) or 's' (0x73) token
  int targetIdx  = frame[6]; // Index 6 holds your page or sub-index identifier
  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container (Index 9)
  int chkIndex = frameSize - 2; // Checksum 2 (chk) sits exactly 1 slot before EOF (Index 8)
  int valIndex = frameSize - 3; // Checksum 1 (val) sits exactly 2 slots before EOF (Index 7)

  int headerSum = 0;
  for (int i = 0; i < valIndex; i++) {
    headerSum += frame[i];
  }
  byte val = (byte)(0x9A + seq + targetIdx + cmdByte);
    if (((byte)(val - 1)) >= 0xF0)
      val--;
  byte chk = (byte)(0xC7 + (5 * seq) + targetIdx + (2 * cmdByte));
     if ((byte)(chk + 1) <= 0x1F)
      chk++;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; // Trailer byte ('d') safely sealing the exact end of the frame
}



void utilGenerateChecksumSWDL(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = frame[2];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(frame);
  
  int eofIndex = frameSize - 1; 
  int chkIndex = frameSize - 2; 
  int valIndex = frameSize - 3; 


  byte val = (0xE9 + seq) & 0xFF;        // 0xE9 + 4 = 0xED (100% Wire Match!)
  byte chk = (0x8F + (0x04 * seq)) & 0xFF; // 0x8F + 16 = 0x9F (100% Wire Match!)

  // 4. In-Place Writing
  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = 0x64; 
}



int utilCalculateFrameSize(const byte* frame) {
  if (frame == NULL || frame[0] != 0x53) return 0;
  // Extract the explicit protocol data length property from index slot 3
  byte embeddedLength = frame[3];
  int totalFrameSize = embeddedLength + 7;

  return totalFrameSize;
}















void utilFinaliseFrame(byte* frame) {
  if (frame == NULL) {
    return;
  }

  panelEngineAdvanceSequence();
  frame[PanelTxProtocol::Common::SequenceNumberOffset] = (byte)(globalHyypSequence & 0x0F);

  int msgType     = frame[PanelTxProtocol::Common::MsgTypeOffset];
  int commandType = frame[PanelTxProtocol::Common::CommandTypeOffset];
  int commandCode  = frame[PanelTxProtocol::Common::CommandCodeOffset];





  // Match 'R' + 'D' + 'L' -> Data Link Initiation
  if (msgType == PanelTxProtocol::DataLinkInitiationFrame::MsgType &&
      commandType == PanelTxProtocol::DataLinkInitiationFrame::CommandType &&
      commandCode == PanelTxProtocol::DataLinkInitiationFrame::CommandCode) {
    
    utilGenerateChecksumSRDL(frame);
    return;
  }


  // Match 'R' + 'D' + 'R' -> Device Ready Pulse
  if (msgType == PanelTxProtocol::DeviceReadyInitiationFrame::MsgType &&
      commandType == PanelTxProtocol::DeviceReadyInitiationFrame::CommandType &&
      commandCode == PanelTxProtocol::DeviceReadyInitiationFrame::CommandCode) {
    
    utilGenerateChecksumSRDR(frame);
    return;
  }



  // Match 'R' + 'D' + 'd' -> Time Sync Request
  if (msgType == PanelTxProtocol::TimeSyncQueryFrame::MsgType &&
      commandType == PanelTxProtocol::TimeSyncQueryFrame::CommandType &&
      commandCode == PanelTxProtocol::TimeSyncQueryFrame::CommandCode) {
    
    utilGenerateChecksumSRDd(frame);
    return;
  }

  // Match 'C' + 'A' + 'S' -> Security Authentication Challenge
  if (msgType == PanelTxProtocol::AuthChallengeFrame::MsgType &&
      commandType == PanelTxProtocol::AuthChallengeFrame::CommandType &&
      commandCode == PanelTxProtocol::AuthChallengeFrame::CommandCode) {
    
    utilGenerateChecksumSCAS(frame);
    return;
  }


    // Match 'R' + 'D' + 'i' -> Device Discovery Inquiry
  if (msgType == PanelTxProtocol::DeviceInquiryFrame::MsgType &&
      commandType == PanelTxProtocol::DeviceInquiryFrame::CommandType &&
      commandCode == PanelTxProtocol::DeviceInquiryFrame::CommandCode) {
    
    utilGenerateChecksumSRDi(frame);
    return;
  }

  // Match Request + 'D' + ('p' Directory, 's' Settings, or 'Z' Zone Names) with Length 3
  if (msgType == PanelTxProtocol::DirectoryPageRequestFrame::MsgType && 
      commandType == PanelTxProtocol::DirectoryPageRequestFrame::CommandType && 
     (commandCode == PanelTxProtocol::DirectoryPageRequestFrame::CommandCode || 
      commandCode == PanelTxProtocol::SettingsPageRequestFrame::CommandCode || 
      commandCode == PanelTxProtocol::ZonePageRequestFrame::CommandCode) && 
      frame[PanelTxProtocol::Common::PayloadLengthOffset] == PanelTxProtocol::DirectoryPageRequestFrame::PayloadLength) {
    utilGenerateChecksumSRDpsZ(frame);
    return;
  }

 
  // Match Write Type 'W' + 'D' + 'T' -> Date/Time Write Update
  if (msgType == PanelTxProtocol::TimeUpdateWriteFrame::MsgType &&
      commandType == PanelTxProtocol::TimeUpdateWriteFrame::CommandType &&
      commandCode == PanelTxProtocol::TimeUpdateWriteFrame::CommandCode) {
    
    utilGenerateChecksumWDT(frame); 
    return;
  }



  // Match Write Type 'W' + 'D' + 'L' -> Log Write Update
  if (msgType == PanelTxProtocol::LogAckFrame::MsgType &&
      commandType == PanelTxProtocol::LogAckFrame::CommandType &&
      commandCode == PanelTxProtocol::LogAckFrame::CommandCode) {
    
    utilGenerateChecksumSWDL(frame); 
    return;
  }


  // Match Write Type 'W' (0x57) + 'A' (0x41) + ('A'|'B' | 'O') -> Arm or Bypass Write Update
  if (msgType == 0x57 && commandType == 0x41 && (commandCode == 0x41 || commandCode == 0x42 || commandCode == 0x4F)) {
    // Routes safely to your specialized verification finalizer stub!
    utilGenerateChecksumSWA(frame); 
    return;
  }


    // Match Write Type 'W' + 'A' + ('A'|'B' | 'O') -> Arm or Bypass Write Update
  if (msgType == PanelTxProtocol::ArmCommandFrame::MsgType &&
      commandType == PanelTxProtocol::ArmCommandFrame::CommandType &&
     (commandCode == PanelTxProtocol::ArmCommandFrame::CommandCode || 
      commandCode == PanelTxProtocol::BypassCommandFrame::CommandCode || 
      commandCode == 0x4F)) { // 🚨 TODO: Map the missing 'AO' (Output/PGM Activation) namespace layout rules here! Build a namespace for PGM output

    
    utilGenerateChecksumSWA(frame); 
    return;
  }


  // Match 'R' (0x52) + 'D' (0x44) + 'u' (0x75) -> Variable Length User Command Text
  if (msgType == 0x52 && commandType == 0x44 && commandCode == 0x75) {
    utilGenerateChecksumSRDu(frame);
    return;
  }



  // ==========================================================================
  // Assemble a diagnostic message highlighting the unhandled header characters
  String errorMsg = "CRITICAL: Rejected outbound frame finalisation! Unknown command frame layout. Header: [";
  errorMsg += String(msgType, HEX) + " " + String(commandType, HEX) + " " + String(commandCode, HEX) + "]";
    // Fire the warning notification straight out to your web client terminal interface
  toTelnetClientSendLog("BOOT ENGINE: " + errorMsg);

  // Hard execution cut: return nothing. The frame remains safely untransmitted.
  return;
}




/**
 * 
 * HardwareChecksum = (FlatSumFromIndex0 + (4 * SequenceID) + 0x5B) & 0xFF
* HardwareChecksum = (FlatSumFromIndex0 + (4 * SequenceID) + 0x53) & 0xFF

 * 
 */





/**
 * End of frame builders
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
  // Extract date and time components from fixed frame index boundaries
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
  
  // 1. Extract raw 4-byte telemetry vector using explicit frame array index slots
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
 * Parses an incoming panel response frame to extract its current clock state.
 * 
 * @param incomingBuffer The raw byte array received from the panel.
 * @param length         The total length of the received frame.
 * @return               A populated PanelDateTime struct containing the calendar values.
 */
PanelDateTime fromPanelParseTimeResponse(const byte* incomingBuffer, int length) {
  PanelDateTime panelClock = {0, 0, 0, 0, false};

  // 1. Safety check: Ensure it matches the 12-byte frame size of a panel clock response
  if (length < 12) return panelClock;

  // 2. Verify frame integrity parameters: SOF ('S') and Header ('D', 'd')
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




   


bool utilIsIncomingFrameValid(const byte* FrameBuffer, int totalLength) {
  if (FrameBuffer == NULL || totalLength < 5) {
    return false;
  }

  // Verify baseline envelope markers match our x64 protocol law
  if (FrameBuffer[0] != 0x53) return false; // Must start with 'S'
  if (FrameBuffer[totalLength - 1] != 0x64) return false; // Must end with 0x64

  return true; // Pass structural inspection cleanly!
}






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
  // 1. Structural Guard: Abort immediately if the incoming panel frame was malformed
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









void utilLogCurrentSystemTime() {
  time_t nowSeconds = time(nullptr);
  struct tm* timeInfo = localtime(&nowSeconds);

  // Buffer size 25 easily holds "YYYY-MM-DD HH:MM:SS"
  char timeBuffer[25];
  strftime(timeBuffer, sizeof(timeBuffer), "%Y-%m-%d %H:%M:%S", timeInfo);

  // Directly pipe it down to your network diagnostics terminal
  toTelnetClientSendLog(timeBuffer);


}


