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
#include "secrets.h"


void toPanelSendData(byte* txBuffer, int finalFrameSize = -1);

// (Red wire) - VREF
// (Yellow Wire) - Ground
// (Purple wire) - Panel to HYYP - D4
// (Blue Wire) - HYYP to Panel - D3



/*
 * ============================================================================
 * INDEXING & DATA STORAGE CONVENTION (CURRENT PANEL STATUS)
 * ============================================================================
 * 1. RAW WIRE LAYER (0-Indexed):
 *    All inbound/outbound protocol frames use 0-based protocol indices
 *    (e.g., Zones 0..63, Partitions 0..7, Stay Profiles 0..3).
 *
 * 2. APPLICATION STATE LAYER (1-Indexed):
 *    Once parsed into currentPanelStatus, all lookup arrays use 1-based
 *    indexing for a direct 1:1 match with physical hardware numbers:
 *      - zones[1..64]         -> Zone 1 to Zone 64         (index 0 unused)
 *      - partitions[1..8]     -> Partition 1 to Partition 8 (index 0 unused)
 *      - stayProfiles[1..4]   -> Stay Profile 1 to 4      (index 0 unused)
 *
 * 3. BOUNDARY RULE:
 *    Translate 0-indexed wire values (+ 1) inside the parser/response handler
 *    before writing to currentPanelStatus. Never mix 0-based offsets inside
 *    application logic.
 * ============================================================================
 */





// ============================================================================
//  1. PROTOCOL DEFINITIONS (INBOUND & OUTBOUND)
// ============================================================================

// ============================================================================
//  INBOUND PROTOCOL CONFIGURATION (PANEL -> ESP)
// ============================================================================

namespace PanelRxProtocol { //From panel
  
  // All Discovery Info ('Di') frame offsets grouped explicitly
  namespace Common {
    constexpr byte SofMarker              = 0x53; // 'S'
    constexpr byte EOFMarker              = 0x64; // 'd'
    constexpr int SofMarkerOffset         = 0;
    constexpr int MsgTypeOffset           = 1;    // Frame identifier position ('R', 'W', etc.)
    constexpr int SequenceNumberOffset    = 2;    // Rolling nonce tracking token position
    constexpr int PayloadLengthOffset     = 3;    // Internal data stream block size indicator
    constexpr int CommandTypeOffset       = 4;    // Primary category marker ('D', 'A', etc.)
    constexpr int CommandCodeOffset       = 5;    // Specific action sub-token marker ('i', 'd', etc.)
    constexpr int PayloadDataStartOffset  = 6;
    constexpr int HeaderOverhead          = 7;    // SOF + Type + SEQ + LEN + VAL + CHK + EOF
  }
  
  
  namespace DiscoverInitFrame {
    constexpr byte MsgType              = 0x52; // 'R' (Read Response)
    constexpr byte CommandType          = 0x44; // 'D'
    constexpr byte CommandCode          = 0x69; // 'i'
    constexpr int StatusByteOffset      = 6;
    constexpr int ProfileTextOffset     = 7;
    constexpr int ProfileTextLen        = 8;
    constexpr int MaxFrameSize          = 18; 
  }
  

  namespace DiscoverPartitionsFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x70; // 'p'
    constexpr int ZoneMaskOffset = 6;    // Bytes 6..13: 8-byte (64-bit) LSB-first zone allocation bitmask (Zones 1..64)
    constexpr int ZoneMaskBytes  = 8;    // 8 bytes x 8 bits = 64 zones
    constexpr int PartitionCount = 8;    // Valid 1-indexed partitions (1..8)
    constexpr int MaxFrameSize   = 17;   // S + R + SEQ + LEN(0x0A) + D + p + 8 mask bytes + VAL + CHK + 'd'
  }



  namespace DiscoverStayProfilesFrame {
    constexpr byte MsgType         = 0x52; // 'R' (Read Response)
    constexpr byte CommandType     = 0x44; // 'D'
    constexpr byte CommandCode     = 0x73; // 's'
    constexpr int ZoneMaskOffset   = 6;    // Start of the 8-byte (64-zone) bypass bitmask
    constexpr int ZoneMaskByteLen  = 8;    // 8 bytes x 8 bits = 64 zones
    constexpr int MaxFrameSize     = 17;   // S + R + SEQ + LEN(0x0A) + D + s + 8 mask bytes + VAL + CHK + 'd'
  }



  namespace DiscoverZonesFrame {
    constexpr byte MsgType        = 0x52; // 'R' (Read Response)
    constexpr byte CommandType    = 0x44; // 'D'
    constexpr byte CommandCode    = 0x5A; // 'Z'
    constexpr int ZoneIndexOffset = 6;    // Index where the Zone ID byte lives
    constexpr int NameTextOffset  = 7;    // Index where the ASCII text row begins
    constexpr int NameTextLen     = 12;   // Fixed length of the text string slot
    constexpr int MaxFrameSize    = 22;   // Rigid 22-byte wire size limit
  }

  namespace DiscoverLogFrame {
    constexpr byte MsgType            = 0x52; // 'R'
    constexpr byte CommandType        = 0x44; // 'D'
    constexpr byte CommandCode        = 0x4C; // 'L'
    constexpr byte EmptyLength        = 0x03; // 3 payload bytes ('D' + 'L' + 0x00)
    constexpr byte EventPayloadLength = 0x0B; // 11 payload bytes ('D' + 'L' + 9 event bytes)
    constexpr int  MinEventFrameSize  = 18;   // S + R + SEQ + 0x0B + D + L + 9 data + VAL + CHK + 'd'

    constexpr int YearOffset          = 6;
    constexpr int MonthOffset         = 7;
    constexpr int DayOffset           = 8;
    constexpr int HourOffset          = 9;
    constexpr int MinuteOffset        = 10;
    constexpr int SecondOffset        = 11;
    constexpr int EventCodeOffset     = 12;
    constexpr int EventTargetOffset   = 13;
    constexpr int EventStateOffset    = 14;
  }


 //This seems to be a general "No" reply. If you send the wrong pin, then it also replies with that - Look at implementing something to capture that (For now assume the person knows their pin)
  namespace DiscoverReportsNoneFrame {   
    constexpr byte MsgType        = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType   = 0x4E; // 'N' (Device Ready Category)
    constexpr byte CommandCode   = 0x05; // Ready confirmation parameter bit
    constexpr int MaxFrameSize   = 9;    // S + H + SEQ + LEN + N + 05 + VAL + CHK + 'd'
  }

  namespace DiscoverReportsAvailableFrame {
    constexpr byte MsgType            = 0x72; // 'r' (Inbound Contact ID report frame)
    constexpr byte CommandType        = 0x44; // 'D'
    constexpr byte CommandCode        = 0x52; // 'R' (Reports)
    constexpr byte PayloadLength      = 0x12; // 18 payload bytes ('D' + 'R' + 16 Contact ID nibbles)
    constexpr int  MaxFrameSize       = 25;   // S + r + SEQ + 0x12 + D + R + 16 data + VAL + CHK + 'd'

    // Ademco Contact ID DTMF Digit Offsets (0x01..0x09 = '1'..'9', 0x0A = '0')
    constexpr int  AccountOffset      = 6;    // 4 digits: Bytes 6..9  (e.g. 0A 0A 0A 01 -> "0001")
    constexpr int  AccountLen         = 4;
    constexpr int  MessageTypeOffset  = 10;   // 2 digits: Bytes 10..11 (01 08 -> "18" Contact ID)
    constexpr int  MessageTypeLen     = 2;
    constexpr int  EventStateOffset   = 12; // 1 digit: Byte 12 (01 = Event/Opening, 03 = Restore/Closing)
    constexpr int  EventCodeOffset    = 13;   // 3 digits: Bytes 13..15 (e.g. 04 04 01 -> 441 Stay Arm/Disarm)
    constexpr int  EventCodeLen       = 3;
    constexpr int  PartitionOffset    = 16;   // 2 digits: Bytes 16..17 (e.g. 0A 01 -> Partition 01)
    constexpr int  PartitionLen       = 2;
    constexpr int  UserOrZoneOffset   = 18;   // 3 digits: Bytes 18..20 (e.g. 0A 0A 02 -> User 002 / Zone)
    constexpr int  UserOrZoneLen      = 3;
    constexpr int  CidChecksumOffset  = 21;   // 1 digit:  Byte 21 (Contact ID checksum digit)
  }

  namespace DiscoverDateFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x64; // 'd'
    constexpr int YearOffset     = 6;
    constexpr int MonthOffset    = 7;
    constexpr int DayOffset      = 8;
    constexpr int MaxFrameSize   = 12;
  }

  namespace DiscoverTimeFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x74; // 't'
    constexpr int HourOffset     = 6;
    constexpr int MinuteOffset   = 7;
    constexpr int SecondOffset   = 8;
    constexpr int MaxFrameSize   = 12;
  }

  namespace DiscoverPanelStatusFrame {
    constexpr byte MsgType             = 0x52; // 'R' (Read Response)
    constexpr byte CommandType         = 0x53; // 'S' (Status)
    constexpr byte CommandCode         = 0x4E; // 'N'
    constexpr int ArmedStatusOffset    = 6;    // Bytes 6..9: 4-bit nibble per partition (P1..P8)
    constexpr int AlertStatusOffset    = 10;   // Bytes 10..13: 4-bit nibble per partition (P1..P8)
    // Byte 14 (Data[8]) is currently unknown / always 0x00 in captures
    constexpr int SystemTroubleOffset  = 15;   // Byte 15 (Data[9]): Additive system trouble bitmask
    constexpr byte AcTroubleMask       = 0x01; // Bit 0 (0x01): 1 = AC Power Fail, 0 = OK
    constexpr byte SirenTroubleMask    = 0x08; // Bit 3 (0x08): 1 = Siren Trouble, 0 = OK
    constexpr byte BatteryTroubleMask  = 0x10; // Bit 4 (0x10): 1 = Battery Trouble, 0 = OK
    constexpr int SystemTrouble2Offset = 16;   // Byte 16 (Data[10]): Secondary system trouble bitmask
    constexpr byte TamperTroubleMask   = 0x80; // Bit 7 (0x80): 1 = Tamper Trouble on panel, 0 = OK
    // Remaining bits in Byte 15 (0x02, 0x04, 0x20, 0x40, 0x80), Byte 16 (0x01..0x40), and Bytes 17..18 (Data[11..12]) are unknown / 0x00
    constexpr int ByteBlockLen         = 4;    // 4 bytes x 2 nibbles = 8 partitions
    constexpr int MaxFrameSize         = 22;   // S + R + SEQ + LEN(0x0F) + S + N + 13 data bytes + VAL + CHK + 'd'
    // Armed Nibble States
    constexpr byte StateDisarmed       = 0x00;
    constexpr byte StateArmedAway      = 0x01;
    constexpr byte StateArmedStay      = 0x02;
  }

  namespace ZoneStatusFrame {
    constexpr byte MsgType          = 0x52; // 'R' (Read Response)
    constexpr byte CommandType      = 0x53; // 'S' (Status)
    constexpr byte CommandCode      = 0x55; // 'U' (Zone Status Update)
    constexpr int MaxFrameSize      = 41;   // Rigid 41-byte wire limit (6 header + 32 matrix + 3 footer)

    // 32 continuous bytes mapping 64 zones (lower nibble = odd zone 1,3..63; upper nibble = even zone 2,4..64)
    constexpr int MatrixStartOffset = 6;
    constexpr int MatrixTotalBytes  = 32;

    // Verified Zone Nibble Bitmasks
    constexpr byte ViolatedMask     = 0x01; // Bit 0 (0x01): 1 = Zone Violated/Open, 0 = Closed
    constexpr byte TamperedMask     = 0x02; // Bit 1 (0x02): 1 = Zone Tampered, 0 = Normal
    constexpr byte BypassedMask     = 0x04; // Bit 2 (0x04): 1 = Zone Manually Bypassed, 0 = Normal
    // NOTE: Bit 3 (0x08) is currently unverified / 0x00 in captures
  }

  namespace HandshakeStatusFrame {
    constexpr byte MsgType                  = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType              = 0x41; // 'A' (Acknowledgment Category)
    constexpr byte CommandCodeAuthSuccess   = 0x01; // Security token accepted pass
    constexpr byte CommandCodeLogAckSuccess = 0x02; // Log record cleared success
    constexpr int MaxFrameSize              = 9;    // S + H + SEQ + LEN + A + Code + VAL + CHK + 'd'
  }
}


// ============================================================================
//  OUTBOUND PROTOCOL CONFIGURATION (ESP -> PANEL)
// ============================================================================
namespace PanelTxProtocol {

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
  
  namespace DiscoverInitFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x69; // 'i'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + i + VAL + CHK + 'd'
  }


  namespace DiscoverPartitionsFrame {
    constexpr byte MsgType        = 0x52; // 'R' (Read Request)
    constexpr byte CommandType    = 0x44; // 'D'
    constexpr byte CommandCode    = 0x70; // 'p'
    constexpr byte PayloadLength  = 0x03; // 2 token bytes + 1 page index byte = 3 payload bytes
    constexpr byte PartitionCount = 8;
    constexpr int PageIndexOffset = 6;   // Index where the target block page byte is injected
    constexpr int TotalFrameSize  = 10;  // S + R + SEQ + LEN + D + p + Index + VAL + CHK + 'd'
  }


  namespace DiscoverStayProfilesFrame {
    constexpr byte MsgType          = 0x52; // 'R' (Read Request)
    constexpr byte CommandType      = 0x44; // 'D'
    constexpr byte CommandCode      = 0x73; // 's'
    constexpr byte PayloadLength    = 0x03; // 2 token bytes + 1 settings index byte = 3 payload bytes
    constexpr byte StayProfileCount = 4;  
    constexpr int PageIndexOffset   = 6;   // Index where the target settings page byte is injected
    constexpr int TotalFrameSize    = 10;  // S + R + SEQ + LEN + D + s + Index + VAL + CHK + 'd'
  }

  namespace DiscoverZonesFrame {
    constexpr byte MsgType        = 0x52; // 'R' (Read Request)
    constexpr byte CommandType    = 0x44; // 'D'
    constexpr byte CommandCode    = 0x5A; // 'Z'
    constexpr byte PayloadLength  = 0x03;
    constexpr byte ZoneCount      = 64;
    constexpr int PageIndexOffset = 6;   
    constexpr int TotalFrameSize  = 10;  // S + R + SEQ + LEN + D + Z + Index + VAL + CHK + 'd'
  }

  namespace DiscoverLogFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x4C; // 'L'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + L + VAL + CHK + 'd'
  }

  namespace DiscoverReportsFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x52; // 'R'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + R + VAL + CHK + 'd'
  }



  namespace DiscoverPanelStatusFrame { // send_frame: 53 52 0F 02 53 4E 05 D2 64
    constexpr byte MsgType       = 0x52;   // 'R' (Read Request)
    constexpr byte CommandType   = 0x53;   // 'S' (Status)
    constexpr byte CommandCode   = 0x4E;   // 'N'
    constexpr byte PayloadLength = 0x02;   // Rigid 2-byte command header (no parameters)
    constexpr int TotalFrameSize = 9;      // S + R + SEQ + LEN + S + N + VAL + CHK + 'd'
  }

  namespace DiscoverZoneStatusFrame {             // send_frame: 53 52 03 02 53 55 FF A9 64
    constexpr byte MsgType       = 0x52;  // 'R' (Read Request)
    constexpr byte CommandType   = 0x53;  // 'S' (Status)
    constexpr byte CommandCode   = 0x55;  // 'U' (Zone Status Update)
    constexpr byte PayloadLength = 0x02;  // Rigid 2-byte command header (no parameters)
    constexpr int TotalFrameSize = 9;     // S + R + SEQ + LEN + S + U + VAL + CHK + 'd'
  }


  namespace DiscoverDateFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x64; // 'd'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + d + VAL + CHK + 'd'
  }

  namespace DiscoverTimeFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x74; // 't'
    constexpr byte PayloadLength = 0x02;
    constexpr int TotalFrameSize = 9;    // S + R + SEQ + LEN + D + t + VAL + CHK + 'd'
  }


  namespace AuthChallengeFrame {
    constexpr byte MsgType       = 0x43; // 'C' (Challenge Format)
    constexpr byte CommandType   = 0x41; // 'A'
    constexpr byte CommandCode   = 0x53; // 'S'
    constexpr byte PayloadLength = 0x08; // 2 token bytes + 6 key bytes = 8 payload bytes
    constexpr int KeyStartOffset = 6;    // Index where the 6-byte cryptographic key payload begins
    constexpr int KeyLen         = 6;    // Fixed character count of the hardware signature key
    constexpr int TotalFrameSize = 15;   // S + C + SEQ + LEN + A + S + 6 Key Bytes + VAL + CHK + 'd'
  }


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
    constexpr byte MsgType          = 0x57; // 'W' (Write Request)
    constexpr byte CommandType      = 0x41; // 'A'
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

  namespace ReportAckFrame {
    constexpr byte MsgType        = 0x48; // 'H'
    constexpr byte CommandType    = 0x41; // 'A'
    constexpr byte CommandCode    = 0x02; // Clear/Acknowledge event parameter
    constexpr byte PayloadLength  = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize  = 9;    // S + H + SEQ + LEN + A + 02 + VAL + CHK + 'd'
  }

 

  namespace RequestAuthFrame {
    constexpr byte MsgType       = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType   = 0x41; // 'A' (Authorization Category)
    constexpr byte CommandCode   = 0x01; // Request parameter bit
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
    constexpr int TotalFrameSize = 9;    // S + H + SEQ + LEN + A + 01 + VAL + CHK + 'd'
  }


  namespace BypassCommandFrame {
    constexpr byte MsgType          = 0x57; // 'W' (Write Request)
    constexpr byte CommandType      = 0x41; // 'A'
    constexpr byte CommandCode      = 0x42; // 'B' (Bypass Allocation)
    constexpr byte PayloadLength    = 0x0A; // Exactly 10 payload data bytes follow
    
    // DATA LAYER COMPONENT OFFSETS
    constexpr int PinStartOffset    = 6;    // Index where the 6-byte scrambled PIN block begins
    constexpr int ZoneOffset        = 12;   // Index for the zone target parameter byte
    constexpr int ActionOffset      = 13;   // Index for the bypass true/false execution flag
    constexpr int TotalFrameSize    = 17;   // S + W + SEQ + LEN + A + B + 6 PIN + Zone + Action + VAL + CHK + 'd'
  }


}


 // ============================================================================
//  2. DATA STRUCTURES & STATE ENUMS
// ============================================================================

struct PanelDateTime {
  byte year;
  byte month;
  byte day;
  byte hour;
  byte minute;
  byte second;
  bool isDateValid;
  bool isTimeValid;
};


struct ZoneStatus {
  uint8_t zoneNumber;         // 1-indexed human zone number (1 to 64)
  bool isBypassed;
  bool isViolated;
  bool isTampered;
  bool isStayBypassed;
  bool isTriggered;
  char zoneName[PanelRxProtocol::DiscoverZonesFrame::NameTextLen + 1];
};


struct PartitionStatus {
  uint8_t partitionNumber;    // 1-indexed human partition number (1 to 8)
  byte activeStayProfile;
  bool allocatedZones[65];    // 1-indexed: allocatedZones[1] corresponds to Zone 1 (index 0 unused)
  bool hasPin;
  bool isAlarming;
  bool isArmed;
  bool isStayArmed;
};


struct StayProfileZones {
  uint8_t stayProfileNumber;  // 1-indexed human stay profile number (1 to 4)
  bool bypassedZones[65];     // 1-indexed: bypassedZones[1] corresponds to Zone 1 (index 0 unused)
};


struct AlarmPanelStatus {
  PanelDateTime panelClock;
  byte initStatusByte;
  char panelModelCode[PanelRxProtocol::DiscoverInitFrame::ProfileTextLen + 1];
  bool hasAcTrouble;
  bool hasSirenTrouble;
  bool hasBatteryTrouble;
  bool hasTamperTrouble;
  ZoneStatus zones[65];               // 1-indexed: zones[1] corresponds to Zone 1 (index 0 unused)
  PartitionStatus partitions[9];      // 1-indexed: partitions[1] corresponds to Partition 1 (index 0 unused)
  StayProfileZones stayProfiles[5];   // 1-indexed: stayProfiles[1] corresponds to Stay Profile 1 (index 0 unused)
};


struct PanelLogEvent {
  PanelDateTime timestamp;
  byte eventCode;
  byte eventTarget;
  byte eventState;
  // Decoded 1-indexed targets (0 = not applicable)
  int partitionNumber;
  int stayProfileNumber;
  int zoneNumber;
  char summary[80];
};


struct PanelContactIdReport {
  char account[5];        // 4-digit account string + null terminator (e.g. "0001")
  int  messageType;       // 2-digit identifier (e.g. 18 = Ademco Contact ID)
  int  eventState;        // 1 = Event / Opening (Disarm/Alarm), 3 = Restore / Closing (Arm/Restore)
  int  eventCode;         // 3-digit Contact ID event code (e.g. 441 = Stay Arm/Disarm, 401 = Away, 130 = Burglary)
  int  partitionNumber;   // 2-digit partition number (e.g. 1..8)
  int  userOrZoneNumber;  // 3-digit user, zone, or stay-profile code (e.g. 2 = User 2, 132 = Stay Profile 2)
  char summary[80];       // Human-readable decoded summary
};



enum class SystemState {
  BootDiscovery,
  InitialAuth,
  SyncDirectory,
  SyncSettings, 
  SyncZones,
  Heartbeat,
  AcknowledgeLog,
  AcknowledgeReport,
  AuthenticationFailed,
  AuthenticationRequired,
  DebugMode,
  SyncTime,
};


enum class PanelResponseType {

  DiscoverInit,               // 44 69 ('D''i') response -> Populates DiscoverInitData
  PartitionData,              // 44 70 ('D''p') response -> Populates DiscoverPartitionsData
  StayProfileData,            // 44 73 ('D''s') response -> Populates DiscoverStayProfilesData
  ZoneData,                   // 44 5A ('D''Z') response -> Populates DiscoverZonesData
  Date,                       // 44 64 ('D''d') response -> Populates DiscoverTimeData
  Time,                       // 44 74 ('D''t') response -> Populates DiscoverTimeData
  PanelStatus,                // 53 4E ('S''N') response -> Populates currentPanelStatus (Partitions & Troubles)
  ReportsEmpty,               // 4E 05 ('N', 0x05) response
  ReportsDetail,
  Normal,                     // 44 4C 00 ('D''L', 0x00) response
  AlertEvent,                 // 44 4C ('D''L') with zone flags
  ZoneStatus,                 // 53 55 ('S''U') response (Zone Update)
  AuthSuccess,                // 41 01 ('A', 0x01) response
  AuthRejected,               // 41 ('A') [other] response
  LogCleared,                 // 57 44 4C ('W''D''L') response
  MalformedFrame,
  UnknownRejection,
  Invalid,
  UnknownResponse,
  
};


enum class HeartbeatStep {
  DiscoverLog,                // 44 4C (DL)
  DiscoverReports,            // 44 52 (DR)
  DiscoverPanelStatus,        // 53 4E (SN)
  DiscoverZoneStatus,         // 53 55 (SU)
  WrapAround                  // Wrap-around sentinel (always last)
};






// ============================================================================
//  3. GLOBAL CONFIGURATION & RUNTIME STATE
// ============================================================================

// ----------------------------------------------------------------------------
//  Hardware, Serial Bus & Protocol Constants
// ----------------------------------------------------------------------------

const int fromPanelPin = D4; // Incoming comms from the panel (Purple Line)
const int toPanelPin   = D3; // Outgoing comms to the panel (Blue Line)
constexpr int panelRXBufferSize = 64;
constexpr int panelTXBufferSize = 64;
constexpr byte hardwareAuthKey[] = {0x05, 0x03, 0x05, 0x02, 0x04, 0x01};
SoftwareSerial panelBusSerial;

constexpr unsigned long frameTimeoutMs = 5; // 5ms silence marks the end of a transmission
constexpr unsigned long lockTimeoutMs = 100;
constexpr unsigned long busIdleTimeoutMs = 40;
constexpr unsigned long authTimeoutMs = 200;
constexpr unsigned long discoveryIntervalMs = 2000; // Poll aggressively during boot
constexpr unsigned long heartbeatIntervalMs = 500; // Drive bus check every
constexpr unsigned long stateWatchDogTimeoutMs = 30000;

// ----------------------------------------------------------------------------
//  Bus Runtime & State Machine Tracking
// ----------------------------------------------------------------------------

byte rxBuffer[panelRXBufferSize];
int rxIndex = 0;
unsigned long lastByteReceivedTimeMs = 0;
byte globalESPSequence = 0x00;     // Counter loops continuously from 0x00 to 0x0F
byte globalPanelSequence = 0x00;    // Stores the last verified Sequence ID sent by the panel
bool isPanelSequenceSynchronized = false;   // Flags if the panel's index matches our math loop rule
bool waitingForPanelResponse = false; 
unsigned long lastFrameSentTimeMs = 0;
unsigned long lastHeartbeatTimeMs = 0;

SystemState currentSystemState = SystemState::BootDiscovery;
SystemState postAuthReturnState = SystemState::Heartbeat;
HeartbeatStep nextHeartbeatStep = HeartbeatStep::DiscoverLog;
byte syncBlockPageIndex = 0x00;  
bool directoryPageSyncComplete = false; // Explicitly tracks Dp page loop completion
bool settingsPageSyncComplete = false; // Explicitly tracks Ds page loop completion
bool zoneSyncNeedsAuthNext = true; // Tracks the alternating toggle (true = Auth, false = Request)
bool zonePageSyncComplete  = false; // Explicitly tracks DZ zone text loop completion

AlarmPanelStatus currentPanelStatus;
PanelLogEvent pendingLogEvent;
PanelContactIdReport pendingCidReport;

// ----------------------------------------------------------------------------
//  Network, MQTT & Telnet Services
// ----------------------------------------------------------------------------

constexpr char otaName[] = "HYYP_Local";
constexpr uint16_t telnetPort = 23;
bool telnetQuietMode = false;
WiFiClient espClient;           
PubSubClient mqttClient(espClient); 
WiFiServer telnetServer(telnetPort);
WiFiClient telnetClient;

constexpr char topic_alarm_status[]   = "ids/alarm/alarm_status";
constexpr char topic_alarm_details[]  = "ids/alarm/alarm_details";
constexpr char topic_alarm_event[]    = "ids/alarm/alarm_event";
constexpr char topic_alarm_commands[] = "ids/alarm/alarm_commands";
constexpr char topic_alarm_avail[]    = "ids/alarm/availability";

constexpr unsigned long mqttReconnectIntervalMs = 5000;
unsigned long mqttLastReconnectAttemptMs = 0;
bool mqttQuickStatusDirty = false;
bool mqttDetailStatusDirty = false;
unsigned long mqttLastQuickStatusPublishMs = 0;
constexpr unsigned long mqttQuickStatusSendIntervalMs = 30*1000;
constexpr unsigned int mqttJsonBufferSize = 5120;
constexpr unsigned int mqttClientBufferSize = mqttJsonBufferSize;

constexpr char hass_node_id_prefix[] = "hyyp_local";
bool mqttHassDiscoveryDirty = false;
int  mqttHassDiscoveryStep  = 0;
char hass_node_id[48];

// ----------------------------------------------------------------------------
//  Time & NTP Synchronization
// ----------------------------------------------------------------------------

constexpr unsigned long maxClockDriftSeconds = 60;
constexpr unsigned long initialPanelClockCheckIntervalMs   = 60 * 1000;
constexpr unsigned long postSyncPanelClockCheckIntervalMs = 10 * 60 * 1000;
unsigned long panelClockCheckIntervalMs = initialPanelClockCheckIntervalMs;
unsigned long lastPanelClockCheckTimeMs = 0;
bool espClockHasFirstSync = false; 
bool panelClockRequiresSync = false;


constexpr unsigned long initialNtpCheckIntervalMs = 60 * 1000;
constexpr unsigned long postSyncNtpCheckIntervalMs = 60 * 60 * 1000;
unsigned long ntpIntervalMs = initialNtpCheckIntervalMs;
unsigned long lastNtpAttemptTimeMs = 0;
WiFiUDP ntpUDP;
NTPClient timeClient(ntpUDP, ntpServerName);


// ============================================================================
//  4. INITIALIZATION & MAIN LOOP
// ============================================================================

void setup() {
  initHardwarePins();
  initWiFiNetwork();
  initMqttService();
  initOTAService();
  initTelnetServer();
  initTimeSyncService();
  initPanelBusSerial();
}


void loop() {
  ArduinoOTA.handle();
  unsigned long now = millis();
  utilSynchroniseEspClock(now);
  panelEngineMaintainInterlock(now);
  utilMaintainTelnetServer();
  panelEngineCheckInboundTraffic(now);
  fromTelnetProcessCommands();
  panelEngineStateMachine(now);
  panelEngineStateWatchdog(now);
  mqttMaintainConnection(now);
  panelEngineMessageHandler(now);
  mqttProcessHassDiscovery();
}


void initHardwarePins() {
  pinMode(fromPanelPin, INPUT);
  pinMode(toPanelPin, OUTPUT);
}


void initWiFiNetwork() {
  WiFi.mode(WIFI_STA);
  WiFi.begin(wifi_ssid, wifi_password); 
}


void initOTAService() {
  ArduinoOTA.setHostname(otaName);
  ArduinoOTA.begin();
}


void initTelnetServer() {
  telnetServer.begin();
  telnetServer.setNoDelay(true); 
}


void initPanelBusSerial() {
  panelBusSerial.begin(19200, SWSERIAL_8N1, fromPanelPin, toPanelPin, false, 256);
}


void initTimeSyncService() {
  setenv("TZ", posixTimezone, 1); 
  tzset();
  timeClient.begin();
}


void initMqttService() {
  snprintf(hass_node_id, sizeof(hass_node_id), "%s_%s", hass_node_id_prefix, hass_node_suffix);
  mqttClient.setServer(mqtt_server, mqtt_port);
  mqttClient.setBufferSize(mqttClientBufferSize);
  mqttClient.setCallback(mqttOnMessageReceived);
  mqttClient.setSocketTimeout(2);
  espClient.setTimeout(1500);
}


// ============================================================================
//  5. PANEL STATE MACHINE & BUS ENGINE
// ============================================================================

void panelEngineStateMachine(unsigned long now) {
  switch (currentSystemState) {
    case SystemState::BootDiscovery:
      panelEngineHandleDiscovery(now);
      break;

    case SystemState::InitialAuth:
      if (waitingForPanelResponse) return;
      toPanelQueueAuthChallenge();
      break;

    case SystemState::SyncDirectory:
      panelEngineHandlePartitionSync();
      break;


    case SystemState::SyncSettings:
      panelEngineHandleStayProfileSync();
      break;

    case SystemState::SyncZones:
      panelEngineHandleZoneSync();
      break;

    case SystemState::Heartbeat:
      panelEngineHandleHeartbeat(now);
      panelEngineManageTimeSync(now);
      break;

    case SystemState::SyncTime:
      panelEngineManageTimeSync(now);
      break;

  
    case SystemState::AcknowledgeLog:
      toPanelSendLogAck();
      break;

    case SystemState::AcknowledgeReport:
      toPanelSendReportAck();

      break;
      
    case SystemState::AuthenticationRequired:
      
      break;

    case SystemState::AuthenticationFailed:
      break;

    default:
      break;
  }
}


void panelEngineStateWatchdog(unsigned long now) {
  static SystemState previousState = SystemState::Heartbeat;
  static unsigned long stateEnteredMs = 0;

  if (currentSystemState == SystemState::DebugMode){
    return;
  }

  if (currentSystemState != previousState) {
    previousState = currentSystemState;
    stateEnteredMs = now;
    return;
  }

  if (currentSystemState > SystemState::Heartbeat) {
    if (now - stateEnteredMs > stateWatchDogTimeoutMs) {
      waitingForPanelResponse = false;
      currentSystemState = SystemState::Heartbeat;
      previousState = SystemState::Heartbeat;
      stateEnteredMs = now;
    }
  }
}


void panelEngineDoFullResync() {
  syncBlockPageIndex        = 0x00;
  directoryPageSyncComplete = false;
  settingsPageSyncComplete  = false;
  zonePageSyncComplete      = false;
  zoneSyncNeedsAuthNext     = true;
  waitingForPanelResponse   = false;
  currentSystemState        = SystemState::BootDiscovery;
}


void panelEngineHandleDiscovery(unsigned long now) {
  if (now - lastHeartbeatTimeMs >= discoveryIntervalMs) {
    lastHeartbeatTimeMs = now;
    toPanelSendDeviceInquiry();
  }
}


void panelEngineHandlePartitionSync() {
  if (directoryPageSyncComplete) {
    currentSystemState = SystemState::SyncSettings; 
    syncBlockPageIndex = 0x00; // Reset pointer cleanly for the next sync phase
    if (telnetQuietMode) return;
    toTelnetClientSendLog("BOOT ENGINE: Directory Profile Sync Complete (Pages 0-7 loaded). Moving to SystemState::SyncSettings.");
    return;
  }
  if (waitingForPanelResponse) return;
  toPanelRequestDirectoryPage();
}


void panelEngineHandleStayProfileSync() {
  if (settingsPageSyncComplete) {
    currentSystemState = SystemState::SyncZones; 
    syncBlockPageIndex = 0x00; 
    toTelnetClientSendLog("BOOT ENGINE: Stay Profile Sync Complete (Pages 0-3 processed). Moving to SystemState::SyncZones.");
    return;
  }
  if (waitingForPanelResponse) return;
  toPanelRequestSettingsPage();
}


void panelEngineHandleZoneSync() {
  if (zonePageSyncComplete) {
    currentSystemState = SystemState::Heartbeat; 
    syncBlockPageIndex = 0x00;
    if (telnetQuietMode) return;
    toTelnetClientSendLog("BOOT ENGINE: Zone Text Sync Complete (Pages 00-3F processed). Moving to SystemState::Heartbeat!");
    return;
  }
  if (waitingForPanelResponse) return;

  if (zoneSyncNeedsAuthNext) {
    toPanelQueueAuthChallenge();
    zoneSyncNeedsAuthNext = false; 
    return;
  } 

  toPanelRequestZonePage();
  zoneSyncNeedsAuthNext = true;

}


void panelEngineHandleHeartbeat(unsigned long now) {
  if (waitingForPanelResponse) return;

  if (now - lastHeartbeatTimeMs >= heartbeatIntervalMs) {
    lastHeartbeatTimeMs = now;

    HeartbeatStep currentStep = nextHeartbeatStep;
    nextHeartbeatStep = static_cast<HeartbeatStep>(
    (static_cast<int>(nextHeartbeatStep) + 1) % static_cast<int>(HeartbeatStep::WrapAround)
    );


    switch (currentStep) {
      case HeartbeatStep::DiscoverLog:
        toPanelSendDiscoverLog();
        break;

      case HeartbeatStep::DiscoverReports:
        toPanelSendDiscoverReports();
        break;

      case HeartbeatStep::DiscoverPanelStatus:
        toPanelSendDiscoverPanelStatus();
        break;

      case HeartbeatStep::DiscoverZoneStatus:
        toPanelSendDiscoverZoneStatus();
        break;

      default:
        nextHeartbeatStep = HeartbeatStep::DiscoverLog;
        break;
    }
  }
}


void panelEngineManageTimeSync(unsigned long now) {

  if (!espClockHasFirstSync) {
    return;
  }

  
  if (panelClockRequiresSync) {
    toPanelSendTimeUpdate();
    panelClockRequiresSync = false;
    return;
  }


  if (currentSystemState == SystemState::SyncTime) {
    if (!waitingForPanelResponse && !currentPanelStatus.panelClock.isTimeValid && currentPanelStatus.panelClock.isDateValid) {
      toPanelSendTimeSyncQuery();
    }
    return;
  }

  if (now - lastPanelClockCheckTimeMs <= panelClockCheckIntervalMs) {
    return;
  }

  lastPanelClockCheckTimeMs = now;
  currentPanelStatus.panelClock.isTimeValid = false;
  currentPanelStatus.panelClock.isDateValid = false;
  currentSystemState = SystemState::SyncTime;
  toPanelSendDateSyncQuery();
}


void panelEngineMessageHandler(unsigned long now) {
  static char mqttJsonBuf[mqttJsonBufferSize];
  bool mqttReady = mqttClient.connected();

  // 1. Drain pending 44 4C (DL) Log Event
  if (pendingLogEvent.summary[0] != '\0') {
    mqttBuildLogEventJson(pendingLogEvent, mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) mqttClient.publish(topic_alarm_event, mqttJsonBuf);
    memset(&pendingLogEvent, 0, sizeof(PanelLogEvent));
  }

  // 2. Drain pending 53 72 (DR) Contact ID Report
  if (pendingCidReport.summary[0] != '\0') {
    mqttBuildReportEventJson(pendingCidReport, mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) mqttClient.publish(topic_alarm_event, mqttJsonBuf);
    memset(&pendingCidReport, 0, sizeof(PanelContactIdReport));
  }

  // 3. Hybrid Quick Status: emit immediately on state change, or every 30s as keep-alive
  if (mqttQuickStatusDirty || (now - mqttLastQuickStatusPublishMs >= mqttQuickStatusSendIntervalMs)) {
    mqttBuildQuickStatusJson(mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) mqttClient.publish(topic_alarm_status, mqttJsonBuf, true);
    mqttQuickStatusDirty = false;
    mqttLastQuickStatusPublishMs = now;
  }

  // 4. On-demand / Post-Sync Details Snapshot
  if (mqttDetailStatusDirty) {
    mqttBuildDetailsJson(mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) mqttClient.publish(topic_alarm_details, mqttJsonBuf, true);
    mqttDetailStatusDirty = false;
  }

}


void panelEngineCheckInboundTraffic(unsigned long now) {
  byte temporaryRxStorage[panelRXBufferSize];
  int freshBytesCount = fromPanelReceiveData(temporaryRxStorage, panelRXBufferSize);

  for (int i = 0; i < freshBytesCount; i++) {
    if (rxIndex < panelRXBufferSize) {
      rxBuffer[rxIndex] = temporaryRxStorage[i];
      rxIndex++;
    }
    lastByteReceivedTimeMs = now; 
  }
  
  if (rxIndex > 0 && (now - lastByteReceivedTimeMs > frameTimeoutMs)) {
    utilLogRawFrame("<-- fromPANEL: ", rxBuffer, rxIndex);
    fromPanelProcessFrame(rxBuffer, rxIndex);
    rxIndex = 0; 
  }
}


void panelEngineMaintainInterlock(unsigned long now) {
  if (!waitingForPanelResponse) return;

  unsigned long timeout = (currentSystemState == SystemState::BootDiscovery) 
                          ? discoveryIntervalMs 
                          : lockTimeoutMs;

  if (now - lastFrameSentTimeMs >= timeout) {
    waitingForPanelResponse = false;
  }
}


void panelEngineWaitForBusIdle() {
  unsigned long start = millis();
  while (millis() - start <= busIdleTimeoutMs) {
    yield();
    panelEngineCheckInboundTraffic(millis());
    if (!waitingForPanelResponse ) return;   
  }
  waitingForPanelResponse = false;   
}



void panelEngineWaitForAuth() {
  unsigned long waitTimerStart = millis();
  while (currentSystemState == SystemState::AuthenticationRequired) {
    yield();
    unsigned long now = millis();
    panelEngineCheckInboundTraffic(now); 
    if (now - waitTimerStart > authTimeoutMs) {
      currentSystemState = postAuthReturnState;
      break; 
    }
  }
}


void panelEngineAdvanceSequence() {
  globalESPSequence = (globalESPSequence + 1) & 0x0F;
}

// ============================================================================
//  6. OUTBOUND FRAME BUILDERS (ESP -> PANEL)
// ============================================================================

void toPanelSendDeviceInquiry() {
  byte txBuffer[panelTXBufferSize]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverInitFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverInitFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverInitFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverInitFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelRequestDirectoryPage() {
  byte txBuffer[panelTXBufferSize]; // Flat stack allocation with zero overhead

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverPartitionsFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverPartitionsFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverPartitionsFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverPartitionsFrame::CommandCode;
  txBuffer[PanelTxProtocol::DiscoverPartitionsFrame::PageIndexOffset] = syncBlockPageIndex;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelRequestSettingsPage() {
  byte txBuffer[panelTXBufferSize]; // Flat stack allocation with zero overhead

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverStayProfilesFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverStayProfilesFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverStayProfilesFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverStayProfilesFrame::CommandCode;
  txBuffer[PanelTxProtocol::DiscoverStayProfilesFrame::PageIndexOffset] = syncBlockPageIndex;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelRequestZonePage() {
  byte txBuffer[panelTXBufferSize]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverZonesFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverZonesFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverZonesFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverZonesFrame::CommandCode;
  txBuffer[PanelTxProtocol::DiscoverZonesFrame::PageIndexOffset] = syncBlockPageIndex;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendDiscoverLog() {
  byte txBuffer[panelTXBufferSize]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverLogFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverLogFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverLogFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverLogFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendDiscoverReports() {
  byte txBuffer[panelTXBufferSize];
  
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverReportsFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverReportsFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverReportsFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverReportsFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendDiscoverPanelStatus() {
  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize];
  
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverPanelStatusFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverPanelStatusFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverPanelStatusFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverPanelStatusFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendDiscoverZoneStatus() {
  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize];
  
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverZoneStatusFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverZoneStatusFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverZoneStatusFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverZoneStatusFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendDateSyncQuery() {
  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize]; // Flat stack allocation with zero overhead

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverDateFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverDateFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverDateFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverDateFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendTimeSyncQuery() {
  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize]; // Flat stack allocation with zero overhead

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::DiscoverTimeFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::DiscoverTimeFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::DiscoverTimeFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::DiscoverTimeFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendTimeUpdate() {
  toPanelQueueAuthChallenge();
  panelClockCheckIntervalMs = postSyncPanelClockCheckIntervalMs;
  byte txBuffer[panelTXBufferSize]; // Flat stack allocation with zero overhead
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


void toPanelQueueAuthChallenge() {
  // toTelnetClientSendLog("BOOT ENGINE: Auth Challenge Queued. Moving to SystemState::AuthenticationRequired.");

  if (currentSystemState != SystemState::AuthenticationRequired) {
    postAuthReturnState = currentSystemState;
  }
  panelEngineWaitForBusIdle();
  currentSystemState = SystemState::AuthenticationRequired;
  toPanelSendAuthChallenge();

  panelEngineWaitForAuth();
}


void toPanelSendAuthChallenge() {
  byte txBuffer[panelTXBufferSize];

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::AuthChallengeFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::AuthChallengeFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::AuthChallengeFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::AuthChallengeFrame::CommandCode;

  for (int i = 0; i < PanelTxProtocol::AuthChallengeFrame::KeyLen; i++) {
    txBuffer[PanelTxProtocol::AuthChallengeFrame::KeyStartOffset + i] = hardwareAuthKey[i];
  }

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendRequestAuth() {
  byte txBuffer[panelTXBufferSize];

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::RequestAuthFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::RequestAuthFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::RequestAuthFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::RequestAuthFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendLogAck() {
  if (waitingForPanelResponse) return;

  byte txBuffer[panelTXBufferSize]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::LogAckFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::LogAckFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::LogAckFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::LogAckFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
  
}


void toPanelSendReportAck() {
  if (waitingForPanelResponse) return;
  byte txBuffer[panelTXBufferSize]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::ReportAckFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::ReportAckFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::ReportAckFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::ReportAckFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
  waitingForPanelResponse = false;
  currentSystemState = SystemState::Heartbeat;
}


void toPanelSendArmCommand(int partitionNum, bool setArm, bool stayArm, int stayProfileNum, const char* rawPin) {
  if (rawPin == NULL) {
    return;
  }

  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize];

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
      modeByte = 0x01;
    } else {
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

  byte txBuffer[panelTXBufferSize]; // Light stack space allocation with zero overhead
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
  panelEngineWaitForBusIdle();

  utilLogRawFrame("--> toPANEL: ", txBuffer, finalFrameSize);
  panelBusSerial.write(txBuffer, finalFrameSize);

  if (txBuffer[0] == 0x53) { 
    waitingForPanelResponse = true;
  }
  lastFrameSentTimeMs = millis();
}

void toPanelSendRawFrame(const char* hex) {
  byte buf[panelTXBufferSize];
  int n = 0;
  while (*hex && n < panelTXBufferSize) {
    char* end;
    long v = strtol(hex, &end, 16);     // skips leading spaces itself
    if (end == hex) break;              // not a number: stop
    buf[n++] = (byte)v;
    hex = end;
  }
  if (n > 0) toPanelSendData(buf, n);
}

// ============================================================================
//  7. INBOUND FRAME DECODERS & PARSERS (PANEL -> ESP)
// ============================================================================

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


 void fromPanelProcessFrame(const byte* buffer, int length) {
  // Decode the incoming response using our updated token parser
   

  PanelResponseType responseType = fromPanelDecodeResponse(buffer, length);

  switch (responseType) {

    case PanelResponseType::DiscoverInit: {
      if (currentSystemState != SystemState::BootDiscovery) {
        break;
      }

      fromPanelParseDiscoveryResponse(buffer, length);
      currentSystemState = SystemState::InitialAuth;      
             
      toTelnetClientSendLog("fromPANEL: 18-byte 'Di' hardware profile frame ingested successfully!");
      toTelnetClientSendLog("fromPANEL: State promoted -> SystemState::InitialAuth. Engine unlocked.");
      break;
    }


    
    case PanelResponseType::PartitionData: {
      if (currentSystemState != SystemState::SyncDirectory) {
        break;
      }

      fromPanelParseDiscoverPartitions(buffer, length, syncBlockPageIndex);
      
      if (syncBlockPageIndex < (PanelTxProtocol::DiscoverPartitionsFrame::PartitionCount - 1)) {
        syncBlockPageIndex++;
      } else {
        directoryPageSyncComplete = true;
      }

      break;
    }


    case PanelResponseType::StayProfileData: {
      if (currentSystemState != SystemState::SyncSettings) {
        break;
      }

      fromPanelParseStayProfiles(buffer, length, syncBlockPageIndex);

      if (syncBlockPageIndex < (PanelTxProtocol::DiscoverStayProfilesFrame::StayProfileCount - 1)) {
        syncBlockPageIndex++;
      } else {
        settingsPageSyncComplete = true;
      }
      break;
    }



    case PanelResponseType::ZoneData: {

      if (currentSystemState != SystemState::SyncZones) {
        break;
      }

      // 1. Parse and store the zone number & cleaned ASCII label into currentPanelStatus.zones
      fromPanelParseDiscoverZones(buffer, length);

      // 2. Synchronous Page Advancement Ladder (Cycles from 0x00 up to 0x3F)
      if (syncBlockPageIndex < (PanelTxProtocol::DiscoverZonesFrame::ZoneCount - 1)) {
        syncBlockPageIndex++; // Step forward to request the next zone index page on the next loop turn
      } else {
        zonePageSyncComplete = true; // All 64 pages loaded, flag completion for the next manager turn
        mqttDetailStatusDirty = true;
        mqttHassDiscoveryDirty = true;
      }
      break;
    }

    case PanelResponseType::Time: {
      if (currentSystemState != SystemState::SyncTime) {
        break;
      }

      fromPanelParseTimeResponse(buffer, length, currentPanelStatus.panelClock);
      long measuredDrift = utilCalculatePanelClockDriftSeconds(currentPanelStatus.panelClock);
      if (measuredDrift > maxClockDriftSeconds) {
        panelClockRequiresSync = true;
      }
        else
      {
        panelClockCheckIntervalMs = postSyncPanelClockCheckIntervalMs;
      }
      currentSystemState = SystemState::Heartbeat;
      postAuthReturnState = currentSystemState;
      break;
    }


    case PanelResponseType::PanelStatus: {
      if (currentSystemState != SystemState::Heartbeat) {
        break;
      }
      fromPanelParseDiscoverPanelStatus(buffer, length);
      break;
    }



    case PanelResponseType::Date: {
      if (currentSystemState != SystemState::SyncTime) {
        break;
      }
      fromPanelParseDateResponse(buffer, length, currentPanelStatus.panelClock);
      break;
    }


      
    case PanelResponseType::ReportsEmpty:{
      break;
    }


    case PanelResponseType::ReportsDetail: {
      if (currentSystemState != SystemState::Heartbeat) {
        break;
      }

      PanelContactIdReport cidReport;
      if (fromPanelParseDiscoverReport(buffer, length, cidReport)) {
        pendingCidReport = cidReport;
        char logLine[128];
        snprintf(logLine, sizeof(logLine), "fromPANEL: [DR CID Acct:%s] %s",
                 cidReport.account, cidReport.summary);
        toTelnetClientSendLog(logLine);
      }

      currentSystemState = SystemState::AcknowledgeReport;
      break;
    }



    case PanelResponseType::Normal:{
      break;
    }

    case PanelResponseType::ZoneStatus: {
      if (currentSystemState != SystemState::Heartbeat) {
        break;
      }
      fromPanelParseZoneStatus(buffer, length);
      break;
    }

    case PanelResponseType::AlertEvent: {
      if (currentSystemState != SystemState::Heartbeat) {
        break;
      }

      PanelLogEvent logEvent;
      if (fromPanelParseDiscoverLog(buffer, length, logEvent)) {
        pendingLogEvent = logEvent;
        char logLine[128];
        snprintf(logLine, sizeof(logLine), "fromPANEL: [DL 20%02u-%02u-%02u %02u:%02u:%02u] %s",
                 logEvent.timestamp.year, logEvent.timestamp.month, logEvent.timestamp.day,
                 logEvent.timestamp.hour, logEvent.timestamp.minute, logEvent.timestamp.second,
                 logEvent.summary);
        toTelnetClientSendLog(logLine);
      }

      currentSystemState = SystemState::AcknowledgeLog;
      break;
    }


    case PanelResponseType::AuthSuccess:{

      if (currentSystemState != SystemState::AuthenticationRequired) {
        break;
      }

      currentSystemState = postAuthReturnState;

      if (currentSystemState == SystemState::InitialAuth) {
        // Step forward into the structural database download state!
        currentSystemState = SystemState::SyncDirectory;
        // toTelnetClientSendLog("BOOT ENGINE: Auth approved. Moving to SystemState::SyncDirectory.");
        break;
      }
        // toTelnetClientSendLog("BOOT ENGINE: Auth approved..");
      break;
    }
      
    case PanelResponseType::AuthRejected:{
      currentSystemState = SystemState::AuthenticationFailed;
      
      toTelnetClientSendLog("CRITICAL ERROR: PANEL REJECTED SECURITY TOKENS!");
      toTelnetClientSendLog("CRITICAL ERROR: System frozen in SystemState::AuthenticationFailed for security.");
      break;
    }


    case PanelResponseType::LogCleared:{
      currentSystemState = SystemState::Heartbeat;
      break;
    }

    case PanelResponseType::UnknownRejection:{
      currentSystemState = SystemState::AuthenticationFailed;
      
      toTelnetClientSendLog("CRITICAL ERROR: UNKNOWN PANEL REJECTION!");
      toTelnetClientSendLog("CRITICAL ERROR: System frozen in SystemState::AuthenticationFailed for security.");
      break;
    }

    case PanelResponseType::Invalid:{
      break;
    }
       
    default:{
      break;
    }
  }
}


PanelResponseType fromPanelDecodeResponse(const byte* incomingBuffer, int incomingLength) {
  // 1. Structural Validation Guard
  if (!utilIsIncomingFrameValid(incomingBuffer, incomingLength)) {
    return PanelResponseType::Invalid;
  }
  
  byte msgType     = incomingBuffer[PanelRxProtocol::Common::MsgTypeOffset];
  byte commandType = incomingBuffer[PanelRxProtocol::Common::CommandTypeOffset];
  byte commandCode = incomingBuffer[PanelRxProtocol::Common::CommandCodeOffset];
  byte payLoadLength  = incomingBuffer[PanelRxProtocol::Common::PayloadLengthOffset];


  // Match 'R' + 'D' + 'i' -> Panel responded to our Boot Discovery Inquiry!
  if (msgType == PanelRxProtocol::DiscoverInitFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverInitFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverInitFrame::CommandCode) {
    return PanelResponseType::DiscoverInit;
  }

  // Match 'R' + 'D' + 'p' -> Panel responded with Directory Profile Page Data
  if (msgType == PanelRxProtocol::DiscoverPartitionsFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverPartitionsFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverPartitionsFrame::CommandCode) {
    return PanelResponseType::PartitionData;
  }


  //  Match 'R' + 'D' + 's' -> Panel Settings Directory Page
  if (msgType == PanelRxProtocol::DiscoverStayProfilesFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverStayProfilesFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverStayProfilesFrame::CommandCode) {
    return PanelResponseType::StayProfileData;
  }


  // Match 'R' + 'D' + 'Z' -> Panel Zone Names Text Directory Page
  if (msgType == PanelRxProtocol::DiscoverZonesFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverZonesFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverZonesFrame::CommandCode) {
    return PanelResponseType::ZoneData;
  }


  // Match 'R' + 'D' + 'd' -> Panel responded with its internal Date values
  if (msgType == PanelRxProtocol::DiscoverDateFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverDateFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverDateFrame::CommandCode) {
      return PanelResponseType::Date;       
  }


    // Match 'R' + 'D' + 't' -> Panel responded with its internal Time values
  if (msgType == PanelRxProtocol::DiscoverTimeFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverTimeFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverTimeFrame::CommandCode) {
      return PanelResponseType::Time;       
  }

// Match 'H' + 'N' + 0x05 -> Panel reports its event queue is completely empty

  if (msgType == PanelRxProtocol::DiscoverReportsNoneFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverReportsNoneFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverReportsNoneFrame::CommandCode) {
    
    return PanelResponseType::ReportsEmpty;
  }

  // Match 'r' + 'D' + 'R' -> Panel responded with active hardware specs data
  if (msgType == PanelRxProtocol::DiscoverReportsAvailableFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverReportsAvailableFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverReportsAvailableFrame::CommandCode) {
    
    return PanelResponseType::ReportsDetail;
  }


  // Match 'R' + 'D' + 'L' -> Panel responded to our DL Handshake
  if (msgType == PanelRxProtocol::DiscoverLogFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverLogFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverLogFrame::CommandCode) {
    
    if (payLoadLength == PanelRxProtocol::DiscoverLogFrame::EmptyLength) {
      return PanelResponseType::Normal; // Standard empty heartbeat pulse
    } 
    
    if (payLoadLength > PanelRxProtocol::DiscoverLogFrame::EmptyLength) {

      return PanelResponseType::AlertEvent; // Contains live event data
    } 
    
    return PanelResponseType::MalformedFrame;
  }


  // Match 'R' + 'S' + 'U' -> Panel responded with Zone Status Update Page Data
  if (msgType == PanelRxProtocol::ZoneStatusFrame::MsgType &&
      commandType == PanelRxProtocol::ZoneStatusFrame::CommandType && 
      commandCode == PanelRxProtocol::ZoneStatusFrame::CommandCode) {
    
    return PanelResponseType::ZoneStatus;
  }


  // Match 'R' + 'S' + 'N' -> Panel responded with Panel Status Data
  if (msgType == PanelRxProtocol::DiscoverPanelStatusFrame::MsgType &&
      commandType == PanelRxProtocol::DiscoverPanelStatusFrame::CommandType && 
      commandCode == PanelRxProtocol::DiscoverPanelStatusFrame::CommandCode) {
    
    return PanelResponseType::PanelStatus;
  }

  // Match 'H' + 'A' -> Handshake General Acknowledgment Frame
  if (msgType == PanelRxProtocol::HandshakeStatusFrame::MsgType &&
      commandType == PanelRxProtocol::HandshakeStatusFrame::CommandType) {
    
    // Evaluate the specific command code from the offset index slot
    if (commandCode == PanelRxProtocol::HandshakeStatusFrame::CommandCodeAuthSuccess) {
      // toTelnetClientSendLog("PARSER: Security token accepted (0x01)!");
      return PanelResponseType::AuthSuccess; 
    } 
    if (commandCode == PanelRxProtocol::HandshakeStatusFrame::CommandCodeLogAckSuccess) {
      // toTelnetClientSendLog("PARSER: Log record cleared successfully (0x02)!");
      return PanelResponseType::LogCleared;
    } 
     
    toTelnetClientSendLog("PARSER: Warning - Unhandled status parameter code received.");
    return PanelResponseType::UnknownRejection; 
    
  }

  return PanelResponseType::UnknownResponse; 
}


void fromPanelParseDiscoveryResponse(const byte* buffer, int length) {
  int requiredMinimum = PanelRxProtocol::DiscoverInitFrame::ProfileTextOffset + 
                        PanelRxProtocol::DiscoverInitFrame::ProfileTextLen;

  if (buffer == NULL || length < requiredMinimum || length > PanelRxProtocol::DiscoverInitFrame::MaxFrameSize) {
    return;
  }

  currentPanelStatus.initStatusByte = buffer[PanelRxProtocol::DiscoverInitFrame::StatusByteOffset];

  for (int i = 0; i < PanelRxProtocol::DiscoverInitFrame::ProfileTextLen; i++) {
    currentPanelStatus.panelModelCode[i] = (char)buffer[PanelRxProtocol::DiscoverInitFrame::ProfileTextOffset + i];
  }
  currentPanelStatus.panelModelCode[PanelRxProtocol::DiscoverInitFrame::ProfileTextLen] = '\0';
}


void fromPanelParseDiscoverPartitions(const byte* frame, int length, int requestedPartitionNum) {
  int targetPartitionNumber = requestedPartitionNum + 1; // Translate 0-indexed wire page (0..7) to 1-indexed partition (1..8)

  if (frame == NULL || length < PanelRxProtocol::DiscoverPartitionsFrame::MaxFrameSize ||
      targetPartitionNumber < 1 || targetPartitionNumber > PanelRxProtocol::DiscoverPartitionsFrame::PartitionCount) {
    return;
  }

  PartitionStatus& targetPartition = currentPanelStatus.partitions[targetPartitionNumber];
  targetPartition.partitionNumber = targetPartitionNumber;
  targetPartition.allocatedZones[0] = false;

  int zoneNumberCounter = 1; // Start counting directly at Zone 1

  for (int byteOffset = 0; byteOffset < PanelRxProtocol::DiscoverPartitionsFrame::ZoneMaskBytes; byteOffset++) {
    int targetByteIndex = PanelRxProtocol::DiscoverPartitionsFrame::ZoneMaskOffset + byteOffset;
    byte currentHardwareByte = frame[targetByteIndex];

    // Extract each individual bit from right-to-left (Bit 0 up to Bit 7)
    for (int bitPosition = 0; bitPosition < 8; bitPosition++) {
      bool isZoneAssigned = (currentHardwareByte >> bitPosition) & 0x01;
      targetPartition.allocatedZones[zoneNumberCounter] = isZoneAssigned;
      zoneNumberCounter++;
    }
  }
}


void fromPanelParseStayProfiles(const byte* buffer, int length, int pageIndex) {
  int targetProfileNumber = pageIndex + 1; // Translate 0-indexed wire page (0..3) to 1-indexed profile (1..4)

  // 1. Guard boundaries on both buffer length and 1-indexed stayProfiles[1..4]
  int requiredMinimum = PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskOffset + 
                        PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskByteLen;

  if (buffer == NULL || length < requiredMinimum || targetProfileNumber < 1 || targetProfileNumber > 4) {
    return;
  }

  StayProfileZones& targetProfile = currentPanelStatus.stayProfiles[targetProfileNumber];
  targetProfile.stayProfileNumber = targetProfileNumber;

  // 2. Unpack 8 bytes x 8 bits = 64 zones into 1-indexed bypassedZones[1..64]
  for (int byteIdx = 0; byteIdx < PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskByteLen; byteIdx++) {
    byte maskByte = buffer[PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskOffset + byteIdx];

    for (int bitIdx = 0; bitIdx < 8; bitIdx++) {
      int zoneNumber = (byteIdx * 8) + bitIdx + 1; // 1-indexed physical zone (1..64)
      targetProfile.bypassedZones[zoneNumber] = (maskByte & (1 << bitIdx)) != 0;
    }
  }
}


void fromPanelParseDiscoverZones(const byte* frame, int length) {
  int requiredMinimum = PanelRxProtocol::DiscoverZonesFrame::NameTextOffset + 
                        PanelRxProtocol::DiscoverZonesFrame::NameTextLen;

  if (frame == NULL || length < requiredMinimum) {
    return;
  }

  int rawZoneIndex = frame[PanelRxProtocol::DiscoverZonesFrame::ZoneIndexOffset];
  int targetZoneNumber = rawZoneIndex + 1; // Translate 0-indexed wire zone (0..63) to 1-indexed zone (1..64)

  if (targetZoneNumber < 1 || targetZoneNumber > 64) {
    return;
  }

  ZoneStatus& targetZone = currentPanelStatus.zones[targetZoneNumber];
  targetZone.zoneNumber = targetZoneNumber;

  int textLength = PanelRxProtocol::DiscoverZonesFrame::NameTextLen;
  int nameOffset = PanelRxProtocol::DiscoverZonesFrame::NameTextOffset;

  // Unconfigured zones return 0xFF across all 12 name bytes -> store as empty string
  if (frame[nameOffset] == 0xFF) {
    targetZone.zoneName[0] = '\0';
    return;
  }

  // Copy raw ASCII text and null-terminate
  for (int i = 0; i < textLength; i++) {
    targetZone.zoneName[i] = (char)frame[nameOffset + i];
  }
  targetZone.zoneName[textLength] = '\0';

  // Trim trailing spaces (0x20) and null bytes (0x00)
  for (int i = textLength - 1; i >= 0; i--) {
    if (targetZone.zoneName[i] == ' ' || targetZone.zoneName[i] == '\0') {
      targetZone.zoneName[i] = '\0';
    } else {
      break;
    }
  }
}


void fromPanelParseDiscoverPanelStatus(const byte* frame, int length) {
  if (frame == NULL || length < PanelRxProtocol::DiscoverPanelStatusFrame::MaxFrameSize) {
    return;
  }

  for (int byteOffset = 0; byteOffset < PanelRxProtocol::DiscoverPanelStatusFrame::ByteBlockLen; byteOffset++) {
    byte armedByte = frame[PanelRxProtocol::DiscoverPanelStatusFrame::ArmedStatusOffset + byteOffset];
    byte alertByte = frame[PanelRxProtocol::DiscoverPanelStatusFrame::AlertStatusOffset + byteOffset];

    // Each byte holds 2 partitions: lower nibble = odd partition (P1,3,5,7), upper nibble = even partition (P2,4,6,8)
    for (int nibbleIdx = 0; nibbleIdx < 2; nibbleIdx++) {
      int targetPartitionNumber = (byteOffset * 2) + nibbleIdx + 1; // 1-indexed (1..8)
      int shift = nibbleIdx * 4;

      byte armedNibble = (armedByte >> shift) & 0x0F;
      byte alertNibble = (alertByte >> shift) & 0x0F;

      bool newArmed     = false;
      bool newStayArmed = false;
      if (armedNibble == PanelRxProtocol::DiscoverPanelStatusFrame::StateArmedAway) {
        newArmed     = true;
        newStayArmed = false;
      } else if (armedNibble == PanelRxProtocol::DiscoverPanelStatusFrame::StateArmedStay) {
        newArmed     = true;
        newStayArmed = true;
      }
      bool newAlarming = (alertNibble != 0x00);

      PartitionStatus& targetPartition = currentPanelStatus.partitions[targetPartitionNumber];
      if (targetPartition.isArmed != newArmed ||
          targetPartition.isStayArmed != newStayArmed ||
          targetPartition.isAlarming != newAlarming) {
        mqttQuickStatusDirty = true;
      }

      targetPartition.partitionNumber = targetPartitionNumber;
      targetPartition.isArmed         = newArmed;
      targetPartition.isStayArmed     = newStayArmed;
      targetPartition.isAlarming      = newAlarming;
    }
  }

  byte troubleByte1 = frame[PanelRxProtocol::DiscoverPanelStatusFrame::SystemTroubleOffset];
  bool newAcTrouble      = (troubleByte1 & PanelRxProtocol::DiscoverPanelStatusFrame::AcTroubleMask) != 0;
  bool newSirenTrouble   = (troubleByte1 & PanelRxProtocol::DiscoverPanelStatusFrame::SirenTroubleMask) != 0;
  bool newBatteryTrouble = (troubleByte1 & PanelRxProtocol::DiscoverPanelStatusFrame::BatteryTroubleMask) != 0;

  byte troubleByte2 = frame[PanelRxProtocol::DiscoverPanelStatusFrame::SystemTrouble2Offset];
  bool newTamperTrouble  = (troubleByte2 & PanelRxProtocol::DiscoverPanelStatusFrame::TamperTroubleMask) != 0;

  if (currentPanelStatus.hasAcTrouble != newAcTrouble ||
      currentPanelStatus.hasSirenTrouble != newSirenTrouble ||
      currentPanelStatus.hasBatteryTrouble != newBatteryTrouble ||
      currentPanelStatus.hasTamperTrouble != newTamperTrouble) {
    mqttQuickStatusDirty = true;
  }

  currentPanelStatus.hasAcTrouble      = newAcTrouble;
  currentPanelStatus.hasSirenTrouble   = newSirenTrouble;
  currentPanelStatus.hasBatteryTrouble = newBatteryTrouble;
  currentPanelStatus.hasTamperTrouble  = newTamperTrouble;
}


void fromPanelParseZoneStatus(const byte* frame, int length) {
  if (frame == NULL || length < PanelRxProtocol::ZoneStatusFrame::MaxFrameSize) {
    return;
  }

  for (int byteOffset = 0; byteOffset < PanelRxProtocol::ZoneStatusFrame::MatrixTotalBytes; byteOffset++) {
    byte zoneByte = frame[PanelRxProtocol::ZoneStatusFrame::MatrixStartOffset + byteOffset];

    // Each byte holds 2 zones: lower nibble = odd zone (1,3..63), upper nibble = even zone (2,4..64)
    for (int nibbleIdx = 0; nibbleIdx < 2; nibbleIdx++) {
      int targetZoneNumber = (byteOffset * 2) + nibbleIdx + 1; // 1-indexed (1..64)
      int shift = nibbleIdx * 4;
      byte zoneNibble = (zoneByte >> shift) & 0x0F;

      bool newViolated = (zoneNibble & PanelRxProtocol::ZoneStatusFrame::ViolatedMask) != 0;
      bool newTampered = (zoneNibble & PanelRxProtocol::ZoneStatusFrame::TamperedMask) != 0;
      bool newBypassed = (zoneNibble & PanelRxProtocol::ZoneStatusFrame::BypassedMask) != 0;

      ZoneStatus& targetZone = currentPanelStatus.zones[targetZoneNumber];
      if (targetZone.isViolated != newViolated ||
          targetZone.isTampered != newTampered ||
          targetZone.isBypassed != newBypassed) {
        mqttQuickStatusDirty = true;
      }

      targetZone.zoneNumber = targetZoneNumber;
      targetZone.isViolated = newViolated;
      targetZone.isTampered = newTampered;
      targetZone.isBypassed = newBypassed;
    }
  }
}


bool fromPanelParseDiscoverLog(const byte* buffer, int length, PanelLogEvent& outEvent) {
  if (buffer == NULL || length < PanelRxProtocol::DiscoverLogFrame::MinEventFrameSize) {
    return false;
  }

  memset(&outEvent, 0, sizeof(PanelLogEvent));

  outEvent.timestamp.year        = buffer[PanelRxProtocol::DiscoverLogFrame::YearOffset];
  outEvent.timestamp.month       = buffer[PanelRxProtocol::DiscoverLogFrame::MonthOffset];
  outEvent.timestamp.day         = buffer[PanelRxProtocol::DiscoverLogFrame::DayOffset];
  outEvent.timestamp.hour        = buffer[PanelRxProtocol::DiscoverLogFrame::HourOffset];
  outEvent.timestamp.minute      = buffer[PanelRxProtocol::DiscoverLogFrame::MinuteOffset];
  outEvent.timestamp.second      = buffer[PanelRxProtocol::DiscoverLogFrame::SecondOffset];
  outEvent.timestamp.isDateValid = true;
  outEvent.timestamp.isTimeValid = true;

  outEvent.eventCode   = buffer[PanelRxProtocol::DiscoverLogFrame::EventCodeOffset];
  outEvent.eventTarget = buffer[PanelRxProtocol::DiscoverLogFrame::EventTargetOffset];
  outEvent.eventState  = buffer[PanelRxProtocol::DiscoverLogFrame::EventStateOffset];

  switch (outEvent.eventCode) {
    case 0x00: { // Partition Away Armed
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = 0;

      if (partNum >= 1 && partNum <= 8) {
        currentPanelStatus.partitions[partNum].activeStayProfile = 0;
        utilRecalculateStayBypassedZones();
      }

      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Away Armed", partNum);
      break;
    }

    case 0x01: { // Partition Stay Armed (both initial 0x01 and profile-switch 0x83)
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      int profNum = ((outEvent.eventTarget >> 4) & 0x0F) + 1;
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = profNum;

      if (partNum >= 1 && partNum <= 8) {
        if (currentPanelStatus.partitions[partNum].activeStayProfile != profNum) {
          currentPanelStatus.partitions[partNum].activeStayProfile = profNum;
          mqttQuickStatusDirty = true;
        }
      }

      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Stay Armed (Profile %d)", partNum, profNum);
      utilRecalculateStayBypassedZones();
      break;
    }

    case 0x02: { // Partition Away Disarmed
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = 0;

      if (partNum >= 1 && partNum <= 8) {
        currentPanelStatus.partitions[partNum].activeStayProfile = 0;
        utilRecalculateStayBypassedZones();
      }

      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Disarmed (Away)", partNum);
      break;
    }

    case 0x03: { // Partition Alarm Canceled / Reset
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      outEvent.partitionNumber = partNum;
      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Alarm Canceled", partNum);
      break;
    }

    case 0x05: { // Partition Zone Alarm Triggered
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      int zoneNum = outEvent.eventState + 1;
      outEvent.partitionNumber = partNum;
      outEvent.zoneNumber      = zoneNum;
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Alarm Triggered (Zone %d)", partNum, zoneNum);
      break;
    }

    case 0x06: { // Partition Zone Alarm Restored
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      int zoneNum = outEvent.eventState + 1;
      outEvent.partitionNumber = partNum;
      outEvent.zoneNumber      = zoneNum;
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Alarm Restored (Zone %d)", partNum, zoneNum);
      break;
    }

    case 0x0D: { // AC Mains Power Fail
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "AC Mains Power Fail");
      break;
    }

    case 0x18: { // AC Mains Power Restored
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "AC Mains Power Restored");
      break;
    }

    case 0x36: { // Partition Stay Disarmed
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = 0;

      if (partNum >= 1 && partNum <= 8) {
        currentPanelStatus.partitions[partNum].activeStayProfile = 0;
        utilRecalculateStayBypassedZones();
      }

      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Disarmed (Stay)", partNum);
      break;
    }

    case 0x41: { // Zone Bypass / Unbypass
      int zoneNum = outEvent.eventTarget + 1;
      bool isBypassed = (outEvent.eventState == 0x01);
      outEvent.zoneNumber = zoneNum;

      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Zone %d %s", zoneNum, isBypassed ? "Bypassed" : "Unbypassed");
      break;
    }


    case 0x55: { // Partition Exit Delay Started
      int partNum = (outEvent.eventTarget & 0x0F) + 1;
      outEvent.partitionNumber = partNum;
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Exit Delay Started", partNum);
      break;
    }




    case 0x57: { // Zone Unbypassed
      int zoneNum = outEvent.eventTarget + 1;
      outEvent.zoneNumber = zoneNum;
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Zone %d Unbypassed", zoneNum);
      break;
    }



    default: {
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Event Code=0x%02X Target=0x%02X State=0x%02X",
               outEvent.eventCode, outEvent.eventTarget, outEvent.eventState);
      break;
    }
  }


  return true;
}


bool fromPanelParseDiscoverReport(const byte* buffer, int length, PanelContactIdReport& outReport) {
  if (buffer == NULL || length < PanelRxProtocol::DiscoverReportsAvailableFrame::MaxFrameSize) {
    return false;
  }

  memset(&outReport, 0, sizeof(PanelContactIdReport));

  // Decode 4-digit account string (preserving leading zeros, e.g. "0001")
  for (int i = 0; i < PanelRxProtocol::DiscoverReportsAvailableFrame::AccountLen; i++) {
    int digit = buffer[PanelRxProtocol::DiscoverReportsAvailableFrame::AccountOffset + i] % 10;
    outReport.account[i] = '0' + digit;
  }
  outReport.account[4] = '\0';

  outReport.messageType = utilDecodeContactIdDigits(
      buffer,
      PanelRxProtocol::DiscoverReportsAvailableFrame::MessageTypeOffset,
      PanelRxProtocol::DiscoverReportsAvailableFrame::MessageTypeLen);

  outReport.eventState = utilDecodeContactIdDigits(
      buffer,
      PanelRxProtocol::DiscoverReportsAvailableFrame::EventStateOffset,
      1);

  outReport.eventCode = utilDecodeContactIdDigits(
      buffer,
      PanelRxProtocol::DiscoverReportsAvailableFrame::EventCodeOffset,
      PanelRxProtocol::DiscoverReportsAvailableFrame::EventCodeLen);

  outReport.partitionNumber = utilDecodeContactIdDigits(
      buffer,
      PanelRxProtocol::DiscoverReportsAvailableFrame::PartitionOffset,
      PanelRxProtocol::DiscoverReportsAvailableFrame::PartitionLen);

  outReport.userOrZoneNumber = utilDecodeContactIdDigits(
      buffer,
      PanelRxProtocol::DiscoverReportsAvailableFrame::UserOrZoneOffset,
      PanelRxProtocol::DiscoverReportsAvailableFrame::UserOrZoneLen);

  const char* stateLabel = (outReport.eventState == 3) ? "Restore/Close" : "Event/Open";

  switch (outReport.eventCode) {


     case 400: { // Away Arm / Disarm by User (target = 130 + userNumber)
      const char* actionLabel = (outReport.eventState == 3) ? "Armed Away" : "Disarmed";
      int userNum = (outReport.userOrZoneNumber > 130) ? (outReport.userOrZoneNumber - 130) : outReport.userOrZoneNumber;
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d %s by User %d", outReport.partitionNumber, actionLabel, userNum);
      break;
    }

    case 401: { // Away Arm / Disarm by User
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d %s (Away) by User %d",
               outReport.partitionNumber,
               (outReport.eventState == 3) ? "Armed Away" : "Disarmed",
               outReport.userOrZoneNumber);
      break;
    }




    case 406: { // Alarm Canceled by User
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Alarm Canceled by User %d",
               outReport.partitionNumber, outReport.userOrZoneNumber);
      break;
    }



    case 409: { // Keyswitch / Remote Arm Away / Disarm
      const char* actionLabel = (outReport.eventState == 3) ? "Armed Away" : "Disarmed";
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d %s via Keyswitch/Remote", outReport.partitionNumber, actionLabel);
      break;
    }

    


    case 132: { // Interior Burglary Zone Alarm
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Interior Burglary %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }


    case 136: { // Outdoor / Perimeter Burglary Zone Alarm
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Perimeter Burglary %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }


    case 441: { // Stay Arm / Disarm by User (target = 130 + userNumber)
      const char* actionLabel = (outReport.eventState == 3) ? "Stay Armed" : "Stay Disarmed";
      if (outReport.userOrZoneNumber > 130) {
        int userNum = outReport.userOrZoneNumber - 130;
        snprintf(outReport.summary, sizeof(outReport.summary),
                 "Partition %d %s by User %d", outReport.partitionNumber, actionLabel, userNum);
      } else {
        snprintf(outReport.summary, sizeof(outReport.summary),
                 "Partition %d %s by User %d", outReport.partitionNumber, actionLabel, outReport.userOrZoneNumber);
      }
      break;
    }


    case 130: { // Burglary Zone Alarm
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Burglary %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }

    case 137: { // Tamper
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Tamper %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }

    case 570: { // Zone Bypass / Unbypass
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Zone %d %s",
               outReport.partitionNumber, outReport.userOrZoneNumber,
               (outReport.eventState == 3) ? "Unbypassed" : "Bypassed");
      break;
    }

    case 301: { // AC Mains Loss / Restore
      snprintf(outReport.summary, sizeof(outReport.summary),
               "System AC Power %s",
               (outReport.eventState == 3) ? "Restored" : "Lost");
      break;
    }

    case 302: { // System Battery Low / Restore
      snprintf(outReport.summary, sizeof(outReport.summary),
               "System Battery %s",
               (outReport.eventState == 3) ? "Restored" : "Low");
      break;
    }

    default: {
      snprintf(outReport.summary, sizeof(outReport.summary),
               "CID %d.%03d (%s) P%d Target %03d",
               outReport.eventState, outReport.eventCode, stateLabel,
               outReport.partitionNumber, outReport.userOrZoneNumber);
      break;
    }
  }

  return true;
}


void fromPanelParseDateResponse(const byte* incomingBuffer, int length, PanelDateTime& panelClock) {
  int requiredMinimum = PanelRxProtocol::DiscoverDateFrame::DayOffset + 1;
  if (incomingBuffer == NULL || length < requiredMinimum) {
    panelClock.isDateValid = false;
    return;
  }

  panelClock.year        = incomingBuffer[PanelRxProtocol::DiscoverDateFrame::YearOffset];
  panelClock.month       = incomingBuffer[PanelRxProtocol::DiscoverDateFrame::MonthOffset];
  panelClock.day         = incomingBuffer[PanelRxProtocol::DiscoverDateFrame::DayOffset];
  panelClock.isDateValid = true;
}


void fromPanelParseTimeResponse(const byte* incomingBuffer, int length, PanelDateTime& panelClock) {
  int requiredMinimum = PanelRxProtocol::DiscoverTimeFrame::SecondOffset + 1;
  if (incomingBuffer == NULL || length < requiredMinimum) {
    panelClock.isTimeValid = false;
    return;
  }

  panelClock.hour        = incomingBuffer[PanelRxProtocol::DiscoverTimeFrame::HourOffset];
  panelClock.minute      = incomingBuffer[PanelRxProtocol::DiscoverTimeFrame::MinuteOffset];
  panelClock.second      = incomingBuffer[PanelRxProtocol::DiscoverTimeFrame::SecondOffset];
  panelClock.isTimeValid = true;
}

// ============================================================================
//  8. FRAME FINALIZATION & CHECKSUM GENERATORS
// ============================================================================

void utilFinaliseFrame(byte* frame) {
  if (frame == NULL) {
    return;
  }

  panelEngineAdvanceSequence();
  frame[PanelTxProtocol::Common::SequenceNumberOffset] = (byte)(globalESPSequence & 0x0F);

  int msgType     = frame[PanelTxProtocol::Common::MsgTypeOffset];
  int commandType = frame[PanelTxProtocol::Common::CommandTypeOffset];
  int commandCode  = frame[PanelTxProtocol::Common::CommandCodeOffset];

  // Match 'R' + 'D' + 'L' -> DL
  if (msgType == PanelTxProtocol::DiscoverLogFrame::MsgType &&
      commandType == PanelTxProtocol::DiscoverLogFrame::CommandType &&
      commandCode == PanelTxProtocol::DiscoverLogFrame::CommandCode) {
    
    utilGenerateChecksumSRDL(frame);
    return;
  }


  // Match 'R' + 'D' + 'R' -> Pulse
  if (msgType == PanelTxProtocol::DiscoverReportsFrame::MsgType &&
      commandType == PanelTxProtocol::DiscoverReportsFrame::CommandType &&
      commandCode == PanelTxProtocol::DiscoverReportsFrame::CommandCode) {
    
    utilGenerateChecksumSRDR(frame);
    return;
  }

  // Match 'R' + 'D' + 'd' -> Date Request
  if (msgType == PanelTxProtocol::DiscoverDateFrame::MsgType &&
      commandType == PanelTxProtocol::DiscoverDateFrame::CommandType &&
      commandCode == PanelTxProtocol::DiscoverDateFrame::CommandCode) {
    
    utilGenerateChecksumSRDd(frame);
    return;
  }

  // Match 'R' + 'D' + 't' -> Time Request
  if (msgType == PanelTxProtocol::DiscoverTimeFrame::MsgType &&
      commandType == PanelTxProtocol::DiscoverTimeFrame::CommandType &&
      commandCode == PanelTxProtocol::DiscoverTimeFrame::CommandCode) {
    
    utilGenerateChecksumSRDt(frame);
    return;
  }


  // Match 'C' + 'A' + 'S' -> Security Authentication Challenge
  if (msgType == PanelTxProtocol::AuthChallengeFrame::MsgType &&
      commandType == PanelTxProtocol::AuthChallengeFrame::CommandType &&
      commandCode == PanelTxProtocol::AuthChallengeFrame::CommandCode) {
    
    utilGenerateChecksumSCAS(frame);
    return;
  }


    // Match 'R' + 'D' + 'i' -> Device Discover Inquiry
  if (msgType == PanelTxProtocol::DiscoverInitFrame::MsgType &&
      commandType == PanelTxProtocol::DiscoverInitFrame::CommandType &&
      commandCode == PanelTxProtocol::DiscoverInitFrame::CommandCode) {
    
    utilGenerateChecksumSRDi(frame);
    return;
  }

  // Match Request + 'D' + ('p' Directory, 's' Settings, or 'Z' Zone Names) with Length 3
  if (msgType == PanelTxProtocol::DiscoverPartitionsFrame::MsgType && 
      commandType == PanelTxProtocol::DiscoverPartitionsFrame::CommandType && 
     (commandCode == PanelTxProtocol::DiscoverPartitionsFrame::CommandCode || 
      commandCode == PanelTxProtocol::DiscoverStayProfilesFrame::CommandCode || 
      commandCode == PanelTxProtocol::DiscoverZonesFrame::CommandCode) && 
      frame[PanelTxProtocol::Common::PayloadLengthOffset] == PanelTxProtocol::DiscoverPartitionsFrame::PayloadLength) {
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


  // Match Handshake Type 'H' + 'A' -> Report Acknowledgment Frame
  if (msgType == PanelTxProtocol::ReportAckFrame::MsgType &&
      commandType == PanelTxProtocol::ReportAckFrame::CommandType &&
      commandCode == PanelTxProtocol::ReportAckFrame::CommandCode) {
    
    utilGenerateChecksumSHA(frame); 
    return;
  }



    // Match Write Type 'W' + 'A' + ('A'|'B' | 'O') -> Arm or Bypass Write Update
  if (msgType == PanelTxProtocol::ArmCommandFrame::MsgType &&
      commandType == PanelTxProtocol::ArmCommandFrame::CommandType &&
      commandCode == PanelTxProtocol::ArmCommandFrame::CommandCode) {
    utilGenerateChecksumSWA(frame); 
    return;
  }


  if (msgType == PanelTxProtocol::BypassCommandFrame::MsgType &&
      commandType == PanelTxProtocol::BypassCommandFrame::CommandType &&
      commandCode == PanelTxProtocol::BypassCommandFrame::CommandCode) { 

    utilGenerateChecksumSWA(frame); 
    return;
  }


// TODO: Map the missing 'AO' (Output/PGM Activation) namespace layout rules here! Build a namespace for PGM output

  // Match 'R' (0x52) + 'D' (0x44) + 'u' (0x75) -> Variable Length User Command Text What is this?? 
  if (msgType == 0x52 && commandType == 0x44 && commandCode == 0x75) {
    utilGenerateChecksumSRDu(frame);
    return;
  }

  // Match 'R' + 'S' + 'N' -> Discover Panel Status Request
  if (msgType == PanelTxProtocol::DiscoverPanelStatusFrame::MsgType &&
      commandType == PanelTxProtocol::DiscoverPanelStatusFrame::CommandType &&
      commandCode == PanelTxProtocol::DiscoverPanelStatusFrame::CommandCode) {
    
    utilGenerateChecksumSRSN(frame);
    return;
  }


  // Match 'R' + 'S' + 'U' -> Discover Zone Status Request
  if (msgType == PanelTxProtocol::DiscoverZoneStatusFrame::MsgType &&
      commandType == PanelTxProtocol::DiscoverZoneStatusFrame::CommandType &&
      commandCode == PanelTxProtocol::DiscoverZoneStatusFrame::CommandCode) {
    
    utilGenerateChecksumSRSU(frame);
    return;
  }




  char msg[160];
  snprintf(msg, sizeof(msg),
          "BOOT ENGINE: CRITICAL: Rejected outbound frame finalisation! "
          "Unknown command frame layout. Header: [%02X %02X %02X]",
          msgType, commandType, commandCode);
  toTelnetClientSendLog(msg);


  return;
}


int utilCalculateFrameSize(const byte* frame) {
  if (frame == NULL || frame[0] != 0x53) return 0;
  // Extract the explicit protocol data length property from index slot 3
  byte embeddedLength = frame[3];
  int totalFrameSize = embeddedLength + 7;

  return totalFrameSize;
}


void utilGenerateChecksumSWA(byte* frame) { //🚨🚨🚨🚨🚨 This function isn't correct. There are times which it doesn't generate the correct checksum
  if (frame == NULL) {
    return;
  }
  int seq                = frame[PanelTxProtocol::Common::SequenceNumberOffset];
  int payloadLenWithCmds = frame[PanelTxProtocol::Common::PayloadLengthOffset]; 

  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex  = frameSize - 1;
  int chkIndex  = frameSize - 2;
  int valIndex  = frameSize - 3;

  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }
  byte val = (byte)((totalSum - 0x51) & 0xFF);

  int payloadScore = 0;
  int scoreLen     = payloadLenWithCmds; 
  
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
  
  byte seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];
  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1; 
  int chkIndex = frameSize - 2;
  int valIndex = frameSize - 3;
  byte val = (0x02 + seq) & 0xFF;
  byte chk = (0x93 + (0x04 * seq)) & 0xFF;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; // Trailer byte ('d')
}


void utilGenerateChecksumSCAS(byte* frame) {
  if (frame == NULL) return;

  byte seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];
  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1; // Maps to the absolute end of the frame container
  int chkIndex = frameSize - 2; // Checksum 2 sits exactly 1 slot before EOF
  int valIndex = frameSize - 3; // Checksum 1 sits exactly 2 slots before EOF

  uint16_t sum1 = 0xF3 + seq;
  byte val = (sum1 + (sum1 >> 8)) & 0xFF;

  uint16_t sum2 = 0xCD + (seq * 0x0A);
  byte chk = (sum2 & 0xFF) + (sum2 >> 8); 

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; 
}


void utilGenerateChecksumSRDu(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract variables from the fixed header slots
  int seq    = frame[PanelTxProtocol::Common::SequenceNumberOffset];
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
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; // Trailer byte ('d')
}


void utilGenerateChecksumSRDR(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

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
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; // Trailer byte ('d')
}


void utilGenerateChecksumSRDL(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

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
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; // Trailer byte ('d') safely sealing the true end of the frame
}


void utilGenerateChecksumSRDd(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract variables into clean native integer trackers
  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

  // 2. DYNAMIC PROTOCOL SIZING
  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1;
  int chkIndex = frameSize - 2;
  int valIndex = frameSize - 3;

  // --- Calculate 'val' ---
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }

  int rawVal = totalSum - 0x53;

  // Carry bit reinjection loop (one's-complement / mod-255 style end-around carry)
  while (rawVal > 0xFF) {
    rawVal = (rawVal & 0xFF) + (rawVal >> 8);
  }
  while (rawVal < 0) {
    rawVal += 255;
  }
  byte val = (byte)rawVal;

  // --- Calculate 'chk' ---
  // No DATA payload for this message type (LEN=0x02 covers only MSG+CMD),
  // and MSG/CMD are constant in every sample seen so far, so their
  // contribution collapses into the fixed constant below.
  const int CHK_CONST = 0x8E;
  const int SEQ_WEIGHT = 4;

  int rawChecksum = (seq * SEQ_WEIGHT) + CHK_CONST;

  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)rawChecksum;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; // Trailer byte ('d') safely sealing the exact end of the frame
}


void utilGenerateChecksumSRDt(byte* frame) {
  if (frame == NULL) return;

  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1;
  int chkIndex = frameSize - 2;
  int valIndex = frameSize - 3;

  // --- Calculate 'val' ---
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }

  int rawVal = totalSum - 0x53;

  while (rawVal > 0xFF) {
    rawVal = (rawVal & 0xFF) + (rawVal >> 8);
  }
  while (rawVal < 0) {
    rawVal += 255;
  }
  byte val = (byte)rawVal;

  // --- Calculate 'chk' ---
  const int CHK_CONST = 0x9E;
  const int SEQ_WEIGHT = 4;

  int rawChecksum = (seq * SEQ_WEIGHT) + CHK_CONST;

  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)rawChecksum;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker;
}


void utilGenerateChecksumSRSN(byte* frame) {
  if (frame == NULL) return;

  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1;
  int chkIndex = frameSize - 2;
  int valIndex = frameSize - 3;

  // --- Calculate 'val' ---
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }

  int rawVal = totalSum - 0x53;

  while (rawVal > 0xFF) {
    rawVal = (rawVal & 0xFF) + (rawVal >> 8);
  }
  while (rawVal < 0) {
    rawVal += 255;
  }
  byte val = (byte)rawVal;

  // --- Calculate 'chk' ---
  const int CHK_CONST = 0x96;
  const int SEQ_WEIGHT = 4;

  int rawChecksum = (seq * SEQ_WEIGHT) + CHK_CONST;

  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)rawChecksum;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker;
}


void utilGenerateChecksumSRSU(byte* frame) {
  if (frame == NULL) return;

  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1;
  int chkIndex = frameSize - 2;
  int valIndex = frameSize - 3;

  // --- Calculate 'val' ---
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }

  int rawVal = totalSum - 0x53;

  while (rawVal > 0xFF) {
    rawVal = (rawVal & 0xFF) + (rawVal >> 8);
  }
  while (rawVal < 0) {
    rawVal += 255;
  }
  byte val = (byte)rawVal;

  // --- Calculate 'chk' ---
  const int CHK_CONST = 0x9D;
  const int SEQ_WEIGHT = 4;

  int rawChecksum = (seq * SEQ_WEIGHT) + CHK_CONST;

  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)rawChecksum;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker;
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
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; 
}


void utilGenerateChecksumSRDpsZ(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract variables into clean native integer trackers
  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];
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
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; // Trailer byte ('d') safely sealing the exact end of the frame
}


void utilGenerateChecksumSWDL(byte* frame) {
  if (frame == NULL) return;

  // 1. Extract the sequence counter from its fixed header index into an int
  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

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
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; 
}


void utilGenerateChecksumSHA(byte* frame) {
  if (frame == NULL) return;

  int seq = frame[PanelTxProtocol::Common::SequenceNumberOffset];

  int frameSize = utilCalculateFrameSize(frame);
  int eofIndex = frameSize - 1;
  int chkIndex = frameSize - 2;
  int valIndex = frameSize - 3;

  // --- VAL ---
  int totalSum = 0;
  for (int i = 0; i < valIndex; i++) {
    totalSum += frame[i];
  }
  byte val = (byte)((totalSum - 0x53) & 0xFF);

  const int CHK_CONST = 0xF3;
  const int SEQ_WEIGHT = 4;

  int rawChecksum = (seq * SEQ_WEIGHT) + CHK_CONST;

  while (rawChecksum > 0xFF) {
    rawChecksum = (rawChecksum & 0xFF) + (rawChecksum >> 8);
  }
  byte chk = (byte)rawChecksum;

  frame[valIndex] = val;
  frame[chkIndex] = chk;
  frame[eofIndex] = PanelTxProtocol::Common::EOFMarker; 
}

// ============================================================================
//  9. MQTT CLIENT & COMMAND DISPATCHER
// ============================================================================

bool systemProcessCommand(const char* rawCommand) {
  if (rawCommand == NULL || rawCommand[0] == '\0') {
    return false;
  }

  char scratch[96];
  strlcpy(scratch, rawCommand, sizeof(scratch));

  char* argv[5] = { NULL, NULL, NULL, NULL, NULL };
  int argc = 0;
  char* token = strtok(scratch, " \t");
  while (token != NULL && argc < 5) {
    argv[argc++] = token;
    token = strtok(NULL, " \t");
  }
  if (argc == 0) {
    return false;
  }

  const char* cmd = argv[0];

  if (strcmp(cmd, "resync") == 0) {
    panelEngineDoFullResync();
    return true;
  }

  if (strcmp(cmd, "refresh") == 0) {
    mqttDetailStatusDirty = true;
    return true;
  }


  if (strcmp(cmd, "arm") == 0) {
    if (argc < 2) return false;
    int partNum = atoi(argv[1]);
    if (partNum < 1 || partNum > 8) return false;
    const char* pinToUse = (argc >= 3) ? argv[2] : armPin;
    toPanelSendArmCommand(partNum, true, false, 1, pinToUse);
    return true;
  }

  if (strcmp(cmd, "stay") == 0) {
    if (argc < 2) return false;
    int partNum = atoi(argv[1]);
    if (partNum < 1 || partNum > 8) return false;

    int profileNum = 1;
    const char* pinToUse = armPin;

    if (argc >= 3) {
      int parsedProf = atoi(argv[2]);
      if (parsedProf >= 1 && parsedProf <= 4 && strlen(argv[2]) == 1) {
        profileNum = parsedProf;
        if (argc >= 4) pinToUse = argv[3];
      } else {
        pinToUse = argv[2];
      }
    }

    toPanelSendArmCommand(partNum, true, true, profileNum, pinToUse);
    return true;
  }

  if (strcmp(cmd, "disarm") == 0) {
    if (argc < 2) return false;
    int partNum = atoi(argv[1]);
    if (partNum < 1 || partNum > 8) return false;
    const char* pinToUse = (argc >= 3) ? argv[2] : armPin;
    toPanelSendArmCommand(partNum, false, false, 1, pinToUse);
    return true;
  }

  if (strcmp(cmd, "bypass") == 0 || strcmp(cmd, "unbypass") == 0) {
    if (argc < 2) return false;
    int zoneNum = atoi(argv[1]);
    if (zoneNum < 1 || zoneNum > 64) return false;
    const char* pinToUse = (argc >= 3) ? argv[2] : armPin;
    bool setBypass = (strcmp(cmd, "bypass") == 0);
    toPanelSendBypassCommand(zoneNum, setBypass, pinToUse);
    return true;
  }

  return false;
}


void mqttMaintainConnection(unsigned long now) {
  if (WiFi.status() != WL_CONNECTED) {
    return;
  }
  if (!mqttEnabled) {
    return;
  }

  static unsigned long retryDelayMs = mqttReconnectIntervalMs;

  if (!mqttClient.connected()) {
    if (now - mqttLastReconnectAttemptMs >= retryDelayMs) {
      panelEngineWaitForBusIdle();
      unsigned long t0 = millis();
      bool ok = mqttClient.connect(otaName, mqtt_user, mqtt_password,
                                  topic_alarm_avail, 0, true, "offline");
      mqttLastReconnectAttemptMs = millis();

      if (ok) {
        retryDelayMs = mqttReconnectIntervalMs;
        toTelnetClientSendLog("MQTT: Connected to broker.");
        mqttClient.publish(topic_alarm_avail, "online", true);
        mqttClient.subscribe(topic_alarm_commands);

        // Push fresh status & details immediately on reconnect
        mqttQuickStatusDirty      = true;
        mqttDetailStatusDirty     = true;
      } else {
        retryDelayMs = min(retryDelayMs * 2, 60000UL); 
        char errBuf[80];
        snprintf(errBuf, sizeof(errBuf), "MQTT: Connect failed (rc=%d, %lu ms), retry in %lus",
                mqttClient.state(), millis() - t0, retryDelayMs / 1000);
        toTelnetClientSendLog(errBuf);
      }
    }
    return;
  }

  mqttClient.loop();
}


void mqttOnMessageReceived(char* topic, byte* payload, unsigned int length) {
  if (strcmp(topic, topic_alarm_commands) != 0) {
    return;
  }

  char cmdBuf[128];
  size_t copyLen = (length < sizeof(cmdBuf) - 1) ? length : (sizeof(cmdBuf) - 1);
  memcpy(cmdBuf, payload, copyLen);
  cmdBuf[copyLen] = '\0';

  // Trim trailing whitespace / newlines
  while (copyLen > 0 && (cmdBuf[copyLen - 1] == '\r' || cmdBuf[copyLen - 1] == '\n' || cmdBuf[copyLen - 1] == ' ')) {
    cmdBuf[--copyLen] = '\0';
  }
  if (copyLen == 0) {
    return;
  }

  char logBuf[160];
  snprintf(logBuf, sizeof(logBuf), "fromMQTT: Executed '%s'", cmdBuf);
  if (systemProcessCommand(cmdBuf)) {
    snprintf(logBuf, sizeof(logBuf), "fromMQTT: Executed '%s'", cmdBuf);
  } else {
    snprintf(logBuf, sizeof(logBuf), "fromMQTT: Invalid command '%s'", cmdBuf);
  }
  toTelnetClientSendLog(logBuf);
}


void mqttBuildQuickStatusJson(char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) return;

  int pos = 0;
  pos += snprintf(outBuf + pos, bufSize - pos,
                  "{\"model\":\"%s\",\"trouble\":{\"ac\":%s,\"battery\":%s,\"siren\":%s,\"tamper\":%s},\"partitions\":[",
                  currentPanelStatus.panelModelCode,
                  currentPanelStatus.hasAcTrouble ? "true" : "false",
                  currentPanelStatus.hasBatteryTrouble ? "true" : "false",
                  currentPanelStatus.hasSirenTrouble ? "true" : "false",
                  currentPanelStatus.hasTamperTrouble ? "true" : "false");

  bool firstPart = true;
  for (int p = 1; p <= 8; p++) {
    const PartitionStatus& part = currentPanelStatus.partitions[p];

    // Check if partition has any zones allocated or is currently armed/alarming
    bool hasZones = false;
    for (int z = 1; z <= 64; z++) {
      if (part.allocatedZones[z]) {
        hasZones = true;
        break;
      }
    }
    if (!hasZones && !part.isArmed && !part.isStayArmed && !part.isAlarming) {
      continue;
    }

    const char* stateStr = "disarmed";
    if (part.isAlarming) stateStr = "triggered";
    else if (part.isStayArmed) stateStr = "armed_stay";
    else if (part.isArmed) stateStr = "armed_away";

    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"state\":\"%s\",\"profile\":%d}",
                      firstPart ? "" : ",",
                      p,
                      stateStr,
                      part.activeStayProfile);
      firstPart = false;
    }
  }

  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, "],\"zones\":{");
  }

  pos = utilAppendZoneFlagArray(outBuf, bufSize, pos, "violated", 0);
  if ((size_t)pos < bufSize) pos += snprintf(outBuf + pos, bufSize - pos, ",");
  pos = utilAppendZoneFlagArray(outBuf, bufSize, pos, "bypassed", 1);
  if ((size_t)pos < bufSize) pos += snprintf(outBuf + pos, bufSize - pos, ",");
  pos = utilAppendZoneFlagArray(outBuf, bufSize, pos, "stay_bypassed", 2);
  if ((size_t)pos < bufSize) pos += snprintf(outBuf + pos, bufSize - pos, ",");
  pos = utilAppendZoneFlagArray(outBuf, bufSize, pos, "tamper", 3);

  if ((size_t)pos < bufSize) {
    snprintf(outBuf + pos, bufSize - pos, "}}");
  }
}


void mqttBuildDetailsJson(char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) return;

  int pos = 0;
  pos += snprintf(outBuf + pos, bufSize - pos, "{\"zones\":[");

  bool firstZone = true;
  for (int z = 1; z <= 64; z++) {
    const ZoneStatus& zn = currentPanelStatus.zones[z];
    // Skip unprogrammed/blank zone names (0xFF or empty)
    if (zn.zoneName[0] == '\0' || (uint8_t)zn.zoneName[0] == 0xFF) {
      continue;
    }

    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"name\":\"%s\"}",
                      firstZone ? "" : ",",
                      z,
                      zn.zoneName);
      firstZone = false;
    }
  }

  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, "],\"partitions\":[");
  }

  bool firstPart = true;
  for (int p = 1; p <= 8; p++) {
    const PartitionStatus& part = currentPanelStatus.partitions[p];
    bool hasZones = false;
    for (int z = 1; z <= 64; z++) {
      if (part.allocatedZones[z]) {
        hasZones = true;
        break;
      }
    }
    if (!hasZones) continue;

    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"zones\":[",
                      firstPart ? "" : ",",
                      p);
      firstPart = false;

      bool firstAlloc = true;
      for (int z = 1; z <= 64; z++) {
        if (part.allocatedZones[z] && (size_t)pos < bufSize) {
          pos += snprintf(outBuf + pos, bufSize - pos,
                          "%s%d",
                          firstAlloc ? "" : ",",
                          z);
          firstAlloc = false;
        }
      }

      if ((size_t)pos < bufSize) {
        pos += snprintf(outBuf + pos, bufSize - pos, "]}");
      }
    }
  }

  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, "],\"stay_profiles\":[");
  }

  for (int prof = 1; prof <= 4; prof++) {
    const StayProfileZones& sp = currentPanelStatus.stayProfiles[prof];
    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"bypass_zones\":[",
                      (prof > 1) ? "," : "",
                      prof);

      bool firstByp = true;
      for (int z = 1; z <= 64; z++) {
        if (sp.bypassedZones[z] && (size_t)pos < bufSize) {
          pos += snprintf(outBuf + pos, bufSize - pos,
                          "%s%d",
                          firstByp ? "" : ",",
                          z);
          firstByp = false;
        }
      }

      if ((size_t)pos < bufSize) {
        pos += snprintf(outBuf + pos, bufSize - pos, "]}");
      }
    }
  }

  if ((size_t)pos < bufSize) {
    snprintf(outBuf + pos, bufSize - pos, "]}");
  }
}


void mqttBuildLogEventJson(const PanelLogEvent& ev, char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) return;

  snprintf(outBuf, bufSize,
           "{\"source\":\"DL\",\"timestamp\":\"%04d-%02d-%02d %02d:%02d:%02d\",\"eventcode\":%u,\"partition\":%d,\"stayprofile\":%d,\"zonenumber\":%d,\"msg\":\"%s\"}",
           2000 + ev.timestamp.year,
           ev.timestamp.month,
           ev.timestamp.day,
           ev.timestamp.hour,
           ev.timestamp.minute,
           ev.timestamp.second,
           ev.eventCode,
           ev.partitionNumber,
           ev.stayProfileNumber,
           ev.zoneNumber,
           ev.summary);
}


void mqttBuildReportEventJson(const PanelContactIdReport& rep, char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) return;

  snprintf(outBuf, bufSize,
           "{\"source\":\"DR\",\"account\":\"%s\",\"eventstate\":%d,\"eventcode\":%d,\"partition\":%d,\"target\":%d,\"msg\":\"%s\"}",
           rep.account,
           rep.eventState,
           rep.eventCode,
           rep.partitionNumber,
           rep.userOrZoneNumber,
           rep.summary);
}


int utilAppendZoneFlagArray(char* outBuf, size_t bufSize, int pos, const char* keyName, int flagType) {
  if (pos < 0 || (size_t)pos >= bufSize) return pos;
  pos += snprintf(outBuf + pos, bufSize - pos, "\"%s\":[", keyName);

  bool first = true;
  for (int z = 1; z <= 64; z++) {
    const ZoneStatus& zn = currentPanelStatus.zones[z];
    bool match = false;
    if (flagType == 0) match = zn.isViolated;
    else if (flagType == 1) match = zn.isBypassed;
    else if (flagType == 2) match = zn.isStayBypassed;
    else if (flagType == 3) match = zn.isTampered;

    if (match && (size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos, "%s%d", first ? "" : ",", z);
      first = false;
    }
  }

  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, "]");
  }
  return pos;
}






//Home assistant

void mqttBuildHassUniqueId(char* outBuf, size_t bufSize, const char* suffix) {
  if (outBuf == NULL || bufSize == 0) return;
  snprintf(outBuf, bufSize, "%s_%s", hass_node_id, suffix);
}


void mqttBuildHassDiscoveryTopic(char* outBuf, size_t bufSize, const char* component, const char* objectId) {
  if (outBuf == NULL || bufSize == 0) return;
  snprintf(outBuf, bufSize, "homeassistant/%s/%s/%s/config", component, hass_node_id, objectId);
}


void mqttBuildHassDeviceJson(char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) return;
  snprintf(outBuf, bufSize,
           "\"dev\":{\"ids\":[\"%s\"],\"name\":\"IDS X-Series Alarm\",\"mf\":\"IDS\",\"mdl\":\"%s\"}",
           hass_node_id,
           currentPanelStatus.panelModelCode[0] != '\0' ? currentPanelStatus.panelModelCode : "X-Series");
}


void mqttBuildHassPartitionConfig(int partNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[16];
  char devJson[160];

  snprintf(objId, sizeof(objId), "p%d", partNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\","
           "\"val_tpl\":\"{%% set s = (value_json.partitions | selectattr('id', 'equalto', %d) | list | first | default({'state':'disarmed'})).state %%}{{ 'armed_home' if s == 'armed_stay' else s }}\","
           "\"cmd_t\":\"%s\",\"pl_disarm\":\"disarm %d\",\"pl_arm_away\":\"arm %d\",\"pl_arm_home\":\"stay %d 1\","
           "\"code_arm_req\":false,\"code_disarm_req\":false,"
           "\"avty_t\":\"%s\",%s}",
           partNum, uniqId,
           topic_alarm_status, partNum,
           topic_alarm_commands, partNum, partNum, partNum,
           topic_alarm_avail, devJson);


}


void mqttBuildHassStayButtonConfig(int partNum, int profileNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[160];

  snprintf(objId, sizeof(objId), "p%d_stay%d", partNum, profileNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d Stay Profile %d\",\"uniq_id\":\"%s\","
           "\"cmd_t\":\"%s\",\"pl_prs\":\"stay %d %d\","
           "\"icon\":\"mdi:shield-home\",\"avty_t\":\"%s\",%s}",
           partNum, profileNum, uniqId,
           topic_alarm_commands, partNum, profileNum,
           topic_alarm_avail, devJson);
}


void mqttBuildHassZoneSensorConfig(int zoneNum, const char* zoneName, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[16];
  char devJson[160];

  snprintf(objId, sizeof(objId), "z%d", zoneNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"%s\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ 'ON' if %d in value_json.zones.violated else 'OFF' }}\","
           "\"avty_t\":\"%s\",%s}",
           zoneName, uniqId,
           topic_alarm_status, zoneNum,
           topic_alarm_avail, devJson);
}


void mqttBuildHassZoneBypassConfig(int zoneNum, const char* zoneName, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[160];

  snprintf(objId, sizeof(objId), "z%d_byp", zoneNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"%s Bypass\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ 'ON' if %d in value_json.zones.bypassed else 'OFF' }}\","
           "\"stat_on\":\"ON\",\"stat_off\":\"OFF\","
           "\"cmd_t\":\"%s\",\"pl_on\":\"bypass %d\",\"pl_off\":\"unbypass %d\","
           "\"icon\":\"mdi:shield-off-outline\",\"avty_t\":\"%s\",%s}",
           zoneName, uniqId,
           topic_alarm_status, zoneNum,
           topic_alarm_commands, zoneNum, zoneNum,
           topic_alarm_avail, devJson);

}


void mqttBuildHassPartitionStatusConfig(int partNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[160];

  snprintf(objId, sizeof(objId), "p%d_status", partNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d Status\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\","
           "\"val_tpl\":\"{%% set p = (value_json.partitions | selectattr('id', 'equalto', %d) | list | first | default({'state':'disarmed','profile':0})) %%}"
           "{{ 'armed_stay_' ~ p.profile if (p.state == 'armed_stay' and p.profile > 0) else p.state }}\","
           "\"icon\":\"mdi:shield-check-outline\",\"avty_t\":\"%s\",%s}",
           partNum, uniqId,
           topic_alarm_status, partNum,
           topic_alarm_avail, devJson);
}


void mqttBuildHassLastEventConfig(char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[160];

  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), "last_event");
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Last Event\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ value_json.msg }}\","
           "\"json_attr_t\":\"%s\","
           "\"icon\":\"mdi:bell-ring-outline\",\"avty_t\":\"%s\",%s}",
           uniqId,
           topic_alarm_event,
           topic_alarm_event,
           topic_alarm_avail, devJson);
}


void mqttBuildHassArmAwayButtonConfig(int partNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[160];

  snprintf(objId, sizeof(objId), "p%d_arm_away", partNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d Arm Away\",\"uniq_id\":\"%s\","
           "\"cmd_t\":\"%s\",\"pl_prs\":\"arm %d\","
           "\"icon\":\"mdi:shield-lock\",\"avty_t\":\"%s\",%s}",
           partNum, uniqId,
           topic_alarm_commands, partNum,
           topic_alarm_avail, devJson);
}


void mqttBuildHassTroubleSensorConfig(const char* name, const char* objId, const char* jsonKey, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[160];

  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"%s\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ 'ON' if value_json.trouble.%s else 'OFF' }}\","
           "\"dev_cla\":\"problem\",\"ent_cat\":\"diagnostic\","
           "\"avty_t\":\"%s\",%s}",
           name, uniqId,
           topic_alarm_status, jsonKey,
           topic_alarm_avail, devJson);
}


void mqttBuildHassRecreateEntitiesConfig(char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[160];

  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), "recreate_entities");
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Recreate Entities\",\"uniq_id\":\"%s\","
           "\"cmd_t\":\"%s\",\"pl_prs\":\"resync\","
           "\"icon\":\"mdi:auto-fix\",\"ent_cat\":\"config\","
           "\"avty_t\":\"%s\",%s}",
           uniqId,
           topic_alarm_commands,
           topic_alarm_avail, devJson);
}


void mqttProcessHassDiscovery() {
  if (!mqttHassDiscoveryDirty || !mqttClient.connected()) {
    return;
  }


  char topicBuf[128];
  char cfgBuf[640];
  char objId[24];

  // Steps 0..7: Partitions 1..8 (+ Stay Profile 1..4 buttons for active partitions)
  if (mqttHassDiscoveryStep < 8) {
    int p = mqttHassDiscoveryStep + 1;
    const PartitionStatus& part = currentPanelStatus.partitions[p];

    bool hasZones = false;
    for (int z = 1; z <= 64; z++) {
      if (part.allocatedZones[z]) {
        hasZones = true;
        break;
      }
    }

    snprintf(objId, sizeof(objId), "p%d", p);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "alarm_control_panel", objId);

    if (hasZones) {
      mqttBuildHassPartitionConfig(p, cfgBuf, sizeof(cfgBuf));
      mqttClient.publish(topicBuf, cfgBuf, true);

      snprintf(objId, sizeof(objId), "p%d_arm_away", p);
      mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "button", objId);
      mqttBuildHassArmAwayButtonConfig(p, cfgBuf, sizeof(cfgBuf));
      mqttClient.publish(topicBuf, cfgBuf, true);

      for (int prof = 1; prof <= 4; prof++) {
        snprintf(objId, sizeof(objId), "p%d_stay%d", p, prof);
        mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "button", objId);
        mqttBuildHassStayButtonConfig(p, prof, cfgBuf, sizeof(cfgBuf));
        mqttClient.publish(topicBuf, cfgBuf, true);
      }
    } else {
      mqttClient.publish(topicBuf, "", true);
    }


    snprintf(objId, sizeof(objId), "p%d_status", p);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "sensor", objId);
    if (hasZones) {
      mqttBuildHassPartitionStatusConfig(p, cfgBuf, sizeof(cfgBuf));
      mqttClient.publish(topicBuf, cfgBuf, true);
    } else {
      mqttClient.publish(topicBuf, "", true);
    }




    mqttHassDiscoveryStep++;
    return;
  }

  // Steps 8..71: Zones 1..64 (Violated binary_sensor + Bypass switch, or empty "" to clear unused)
  if (mqttHassDiscoveryStep < 72) {
    int z = (mqttHassDiscoveryStep - 8) + 1;
    const ZoneStatus& zn = currentPanelStatus.zones[z];
    bool isConfigured = (zn.zoneName[0] != '\0' && (uint8_t)zn.zoneName[0] != 0xFF);

    snprintf(objId, sizeof(objId), "z%d", z);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", objId);
    if (isConfigured) {
      mqttBuildHassZoneSensorConfig(z, zn.zoneName, cfgBuf, sizeof(cfgBuf));
      mqttClient.publish(topicBuf, cfgBuf, true);
    } else {
      mqttClient.publish(topicBuf, "", true);
    }

    snprintf(objId, sizeof(objId), "z%d_byp", z);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "switch", objId);
    if (isConfigured) {
      mqttBuildHassZoneBypassConfig(z, zn.zoneName, cfgBuf, sizeof(cfgBuf));
      mqttClient.publish(topicBuf, cfgBuf, true);
    } else {
      mqttClient.publish(topicBuf, "", true);
    }

    mqttHassDiscoveryStep++;
    return;
  }

  // Step 72: Global Push Info / Last Event sensor (DL & DR)
  if (mqttHassDiscoveryStep == 72) {
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "sensor", "last_event");
    mqttBuildHassLastEventConfig(cfgBuf, sizeof(cfgBuf));
    mqttClient.publish(topicBuf, cfgBuf, true);

    mqttHassDiscoveryStep++;
    return;
  }


  // Step 73: System Trouble binary_sensors (AC, Battery, Siren, Tamper)
  if (mqttHassDiscoveryStep == 73) {
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_ac");
    mqttBuildHassTroubleSensorConfig("AC Trouble", "tr_ac", "ac", cfgBuf, sizeof(cfgBuf));
    mqttClient.publish(topicBuf, cfgBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_battery");
    mqttBuildHassTroubleSensorConfig("Battery Trouble", "tr_battery", "battery", cfgBuf, sizeof(cfgBuf));
    mqttClient.publish(topicBuf, cfgBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_siren");
    mqttBuildHassTroubleSensorConfig("Siren Trouble", "tr_siren", "siren", cfgBuf, sizeof(cfgBuf));
    mqttClient.publish(topicBuf, cfgBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_tamper");
    mqttBuildHassTroubleSensorConfig("Tamper Trouble", "tr_tamper", "tamper", cfgBuf, sizeof(cfgBuf));
    mqttClient.publish(topicBuf, cfgBuf, true);

    mqttHassDiscoveryStep++;
    return;
  }


  // Step 74: Configuration utility button (Recreate Entities -> resync)
  if (mqttHassDiscoveryStep == 74) {
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "button", "recreate_entities");
    mqttBuildHassRecreateEntitiesConfig(cfgBuf, sizeof(cfgBuf));
    mqttClient.publish(topicBuf, cfgBuf, true);

    mqttHassDiscoveryStep++;
    return;
  }





  // Done
  mqttHassDiscoveryDirty = false;
  mqttHassDiscoveryStep  = 0;
  toTelnetClientSendLog("MQTT: Home Assistant discovery configs published.");
}































// ============================================================================
//  10. GENERAL & TIME UTILITIES
// ============================================================================

bool utilIsIncomingFrameValid(const byte* FrameBuffer, int totalLength) {
  if (FrameBuffer == NULL || totalLength < 5) {
    return false;
  }

  // Verify baseline envelope markers match our x64 protocol law
  if (FrameBuffer[0] != 0x53) return false; // Must start with 'S'
  if (FrameBuffer[totalLength - 1] != 0x64) return false; // Must end with 0x64

  return true; // Pass structural inspection cleanly!
}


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


int utilDecodeContactIdDigits(const byte* buffer, int offset, int count) {
  int value = 0;
  for (int i = 0; i < count; i++) {
    int digit = buffer[offset + i] % 10; // 0x0A % 10 == 0, 0x01..0x09 % 10 == 1..9
    value = (value * 10) + digit;
  }
  return value;
}


void utilRecalculateStayBypassedZones() {
  for (int z = 1; z <= 64; z++) {
    bool stayBypassed = false;

    for (int p = 1; p <= 8; p++) {
      byte profNum = currentPanelStatus.partitions[p].activeStayProfile;
      if (profNum >= 1 && profNum <= 4 &&
          currentPanelStatus.partitions[p].allocatedZones[z] &&
          currentPanelStatus.stayProfiles[profNum].bypassedZones[z]) {
        stayBypassed = true;
        break;
      }
    }

    if (currentPanelStatus.zones[z].isStayBypassed != stayBypassed) {
      mqttQuickStatusDirty = true;
    }

    currentPanelStatus.zones[z].isStayBypassed = stayBypassed;
  }
}


void utilSynchroniseEspClock(unsigned long now) {

  // 1. Guard Gate: Exit early if the designated interval has not passed yet
  if (now - lastNtpAttemptTimeMs < ntpIntervalMs) {
    return;
  }
  lastNtpAttemptTimeMs = now;


  if (!timeClient.update()) {
    return;
  }

  // 3. Extract and inject the raw Unix Epoch into the ESP8266's internal system clock
  time_t epochTime = timeClient.getEpochTime();
  struct timeval tv = { .tv_sec = epochTime, .tv_usec = 0 };
  settimeofday(&tv, NULL);

  // 4. Update state variables on first success (shifts retry from 60 seconds to 60 minutes)
  if (!espClockHasFirstSync) {
    espClockHasFirstSync = true;
    ntpIntervalMs = postSyncNtpCheckIntervalMs; 
  }
}


long utilCalculatePanelClockDriftSeconds(PanelDateTime panelTime) {
  if (!panelTime.isDateValid || !panelTime.isTimeValid) return -1;

  time_t nowSeconds;
  time(&nowSeconds);
  struct tm *timeStructure = localtime(&nowSeconds);

  struct tm panelTm = *timeStructure; 
  
  panelTm.tm_year = (2000 + panelTime.year) - 1900;
  panelTm.tm_mon  = panelTime.month - 1;
  panelTm.tm_mday = panelTime.day;
  panelTm.tm_hour = panelTime.hour;
  panelTm.tm_min  = panelTime.minute;
  panelTm.tm_sec  = panelTime.second;
  panelTm.tm_isdst = -1;

  time_t panelSeconds = mktime(&panelTm);

  long absoluteDriftSeconds = abs((long)(nowSeconds - panelSeconds));

  return absoluteDriftSeconds;
}


void utilLogRawFrame(const char* direction, const byte* frame, int frameSize) {
  if (frame == NULL || frameSize <= 0 || telnetQuietMode || !telnetActive()) return;

  char line[160];
  int n = snprintf(line, sizeof(line), "%s", direction);
  for (int i = 0; i < frameSize && n < (int)sizeof(line) - 4; i++) {
    n += snprintf(line + n, sizeof(line) - n, "%02X ", frame[i]);
  }
  toTelnetClientSendLog(line);
}

// ============================================================================
//  11. TELNET SERVER & DIAGNOSTIC CLI
// ============================================================================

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


void fromTelnetProcessCommands() {
  if (!telnetClient || !telnetClient.available()) {
    return;
  }

  char rawLine[160];
  size_t bytesRead = telnetClient.readBytesUntil('\n', rawLine, sizeof(rawLine) - 1);
  rawLine[bytesRead] = '\0';

  while (bytesRead > 0 && (rawLine[bytesRead - 1] == '\r' || rawLine[bytesRead - 1] == '\n' || rawLine[bytesRead - 1] == ' ')) {
    rawLine[--bytesRead] = '\0';
  }
  if (bytesRead == 0) {
    return;
  }

  // 1. Delegate shared action commands (arm, stay, disarm, bypass, unbypass, resync)
  if (systemProcessCommand(rawLine)) {
    char logBuf[128];
    snprintf(logBuf, sizeof(logBuf), "fromTELNET: Executed '%s'", rawLine);
    toTelnetClientSendLog(logBuf);
    return;
  }

  // 2. Handle Telnet-only diagnostic & manual bus commands
  if (strncmp(rawLine, "raw ", 4) == 0) {
    const char* hexPayload = rawLine + 4;
    while (*hexPayload == ' ') hexPayload++;
    if (*hexPayload == '\0') {
      toTelnetClientSendLog("Error: Usage 'raw <hex bytes...>'");
      return;
    }
    toTelnetClientSendLog("fromTELNET: Queueing raw frame...");
    toPanelSendRawFrame(String(hexPayload).c_str());
    return;
  }

  char* argv[5] = { NULL, NULL, NULL, NULL, NULL };
  int argc = 0;
  char* token = strtok(rawLine, " \t");
  while (token != NULL && argc < 5) {
    argv[argc++] = token;
    token = strtok(NULL, " \t");
  }

  const char* cmd = argv[0];
  char logBuf[96];

  if (strcmp(cmd, "help") == 0 || strcmp(cmd, "?") == 0) {
    toTelnetPrintHelp();
    return;
  }

  if (strcmp(cmd, "status") == 0) {
    toTelnetPrintStatus();
    return;
  }
  if (strcmp(cmd, "quiet") == 0) {
    telnetQuietMode = true;
    toTelnetClientSendLog("fromTELNET: Quiet mode ON (raw bus hex hidden).");
    return;
  }

  if (strcmp(cmd, "verbose") == 0) {
    telnetQuietMode = false;
    toTelnetClientSendLog("fromTELNET: Verbose mode ON (all bus traffic shown).");
    return;
  }
  if (strcmp(cmd, "time") == 0) {
    toTelnetPrintTime();
    return;
  }

  if (strcmp(cmd, "zones") == 0) {
    toTelnetPrintZones(argc > 1 ? argv[1] : NULL);
    return;
  }

  if (strcmp(cmd, "json") == 0) {
    if (argc >= 2 && strcmp(argv[1], "q") == 0) {
      mqttQuickStatusDirty = true;
    } else if (argc >= 2 && strcmp(argv[1], "d") == 0) {
      mqttDetailStatusDirty = true;
    } else {
      toTelnetClientSendLog("Error: Usage 'json <q | d>'");
    }
    return;
  }



  if (strcmp(cmd, "partitions") == 0) {
    toTelnetPrintPartitions();
    return;
  }

  if (strcmp(cmd, "profiles") == 0) {
    toTelnetPrintProfiles();
    return;
  }

  if (strcmp(cmd, "synctime") == 0) {
    toTelnetClientSendLog("fromTELNET: Queueing time sync frame (WDT)...");
    toPanelSendTimeUpdate();
    return;
  }

  if (strcmp(cmd, "auth") == 0) {
    toTelnetClientSendLog("fromTELNET: Queueing auth challenge...");
    toPanelQueueAuthChallenge();
    return;
  }

  if (strcmp(cmd, "mem") == 0 || strcmp(cmd, "memory") == 0) {
    toTelnetPrintMemory();
    return;
  }


  if (strcmp(cmd, "debug") == 0) {
    if (argc < 2) {
      toTelnetClientSendLog("Error: Usage 'debug <on | off>'");
      return;
    }
    if (strcmp(argv[1], "on") == 0) {
      currentSystemState = SystemState::DebugMode;
      toTelnetClientSendLog("fromTELNET: Debugging Enabled (SystemState::DebugMode).");
    } else if (strcmp(argv[1], "off") == 0) {
      currentSystemState = SystemState::Heartbeat;
      toTelnetClientSendLog("fromTELNET: Debugging Disabled (SystemState::Heartbeat).");
    } else {
      toTelnetClientSendLog("Error: Usage 'debug <on | off>'");
    }
    return;
  }

  if (strcmp(cmd, "poll") == 0) {
    if (argc < 2) {
      toTelnetClientSendLog("Error: Usage 'poll <panel | zones | all>'");
      return;
    }
    if (strcmp(argv[1], "panel") == 0) {
      toTelnetClientSendLog("fromTELNET: Polling Panel Status (SN)...");
      toPanelSendDiscoverPanelStatus();
    } else if (strcmp(argv[1], "zones") == 0) {
      toTelnetClientSendLog("fromTELNET: Polling Zone Status (SU)...");
      toPanelSendDiscoverZoneStatus();
    } else if (strcmp(argv[1], "all") == 0) {
      toTelnetClientSendLog("fromTELNET: Polling Panel Status (SN) + Zone Status (SU)...");
      toPanelSendDiscoverPanelStatus();
      toPanelSendDiscoverZoneStatus();
    } else {
      toTelnetClientSendLog("Error: Usage 'poll <panel | zones | all>'");
    }
    return;
  }

  snprintf(logBuf, sizeof(logBuf), "Unknown or invalid command '%s'. Type 'help' for commands.", cmd);
  toTelnetClientSendLog(logBuf);
}


bool telnetActive() {
  return telnetClient && telnetClient.connected();
}

void toTelnetClientSendLog(const char* msg) {
  if (!telnetActive()) return;
  telnetClient.println(msg);
}


void toTelnetPrintHelp() {
  toTelnetClientSendLog("=== HYYP Local Controller CLI ===");
  toTelnetClientSendLog("  help                             - Show this command reference");
  toTelnetClientSendLog("  status                           - Overview: clocks, troubles, partitions");
  toTelnetClientSendLog("  time                             - Compare ESP clock vs Panel clock");
  toTelnetClientSendLog("  zones [all | active | <1..64>]   - Show zone states (default: configured)");
  toTelnetClientSendLog("  partitions                       - Show partition states & zone maps");
  toTelnetClientSendLog("  profiles                         - Show stay profile bypass zone maps");
  toTelnetClientSendLog("  arm <1..8> [pin]                 - Away arm partition");
  toTelnetClientSendLog("  stay <1..8> [profile 1..4] [pin] - Stay arm partition (default profile 1)");
  toTelnetClientSendLog("  disarm <1..8> [pin]              - Disarm partition");
  toTelnetClientSendLog("  bypass <1..64> [pin]             - Bypass zone");
  toTelnetClientSendLog("  unbypass <1..64> [pin]           - Unbypass zone");
  toTelnetClientSendLog("  poll <panel | zones | all>       - Request live SN / SU status frames");
  toTelnetClientSendLog("  synctime                         - Push ESP time to panel");
  toTelnetClientSendLog("  auth                             - Send auth challenge");
  toTelnetClientSendLog("  debug <on | off>                 - Toggle SystemState::DebugMode");
  toTelnetClientSendLog("  raw <hex bytes...>               - Inject raw hex frame");
}


void toTelnetPrintStatus() {
  char line[128];
  toTelnetClientSendLog("=== PANEL STATUS OVERVIEW ===");

  snprintf(line, sizeof(line), "State   : %s | Model: %s",
           (currentSystemState == SystemState::DebugMode) ? "DEBUG_MODE" : "RUNNING_HEARTBEAT",
           (currentPanelStatus.panelModelCode[0] != '\0') ? currentPanelStatus.panelModelCode : "UNKNOWN");
  toTelnetClientSendLog(line);

  toTelnetPrintTime();

  snprintf(line, sizeof(line), "Troubles: AC=%s | BAT=%s | SIREN=%s | TAMPER=%s",
           currentPanelStatus.hasAcTrouble      ? "FAIL" : "OK",
           currentPanelStatus.hasBatteryTrouble ? "FAIL" : "OK",
           currentPanelStatus.hasSirenTrouble   ? "FAIL" : "OK",
           currentPanelStatus.hasTamperTrouble  ? "ACTIVE" : "OK");
  toTelnetClientSendLog(line);

  toTelnetClientSendLog("--- Partitions ---");
  for (int p = 1; p <= 8; p++) {
    const PartitionStatus& part = currentPanelStatus.partitions[p];
    char armState[24] = "DISARMED";
    if (part.isArmed) {
      if (part.isStayArmed && part.activeStayProfile > 0) {
        snprintf(armState, sizeof(armState), "ARMED_STAY (P%d)", part.activeStayProfile);
      } else if (part.isStayArmed) {
        snprintf(armState, sizeof(armState), "ARMED_STAY");
      } else {
        snprintf(armState, sizeof(armState), "ARMED_AWAY");
      }
    }
    snprintf(line, sizeof(line), "  P%d: %-15s | Alarm: %s",
             p, armState, part.isAlarming ? "ALARMING!" : "NORMAL");
    toTelnetClientSendLog(line);
  }
}


void toTelnetPrintTime() {
  char espTimeStr[32];
  char panelTimeStr[36];
  utilCliFormatEspTime(espTimeStr, sizeof(espTimeStr));
  utilCliFormatPanelTime(panelTimeStr, sizeof(panelTimeStr));

  char line[96];
  snprintf(line, sizeof(line), "ESP Clock   : %s", espTimeStr);
  toTelnetClientSendLog(line);
  snprintf(line, sizeof(line), "Panel Clock : %s", panelTimeStr);
  toTelnetClientSendLog(line);
}


void toTelnetPrintZones(const char* filterArg) {
  if (filterArg == NULL || filterArg[0] == '\0') {
    toTelnetClientSendLog("=== CONFIGURED ZONES ===");
    int shown = 0;
    for (int z = 1; z <= 64; z++) {
      const ZoneStatus& zone = currentPanelStatus.zones[z];
      if (zone.zoneName[0] != '\0' || zone.isViolated || zone.isTampered || zone.isBypassed || zone.isStayBypassed) {
        toTelnetPrintSingleZone(z);
        shown++;
      }
    }
    if (shown == 0) {
      toTelnetClientSendLog("No configured or active zones found (try 'zones all').");
    }
    return;
  }

  if (strcmp(filterArg, "all") == 0) {
    toTelnetClientSendLog("=== ALL ZONES (1..64) ===");
    for (int z = 1; z <= 64; z++) {
      toTelnetPrintSingleZone(z);
    }
    return;
  }

  if (strcmp(filterArg, "active") == 0) {
    toTelnetClientSendLog("=== ACTIVE ZONES (Violated / Tampered / Bypassed / Stay Bypassed) ===");
    int shown = 0;
    for (int z = 1; z <= 64; z++) {
      const ZoneStatus& zone = currentPanelStatus.zones[z];
      if (zone.isViolated || zone.isTampered || zone.isBypassed || zone.isStayBypassed) {
        toTelnetPrintSingleZone(z);
        shown++;
      }
    }
    if (shown == 0) {
      toTelnetClientSendLog("All zones secure, untampered, and unbypassed.");
    }
    return;
  }

  int targetZone = atoi(filterArg);
  if (targetZone >= 1 && targetZone <= 64) {
    toTelnetPrintSingleZone(targetZone);
  } else {
    toTelnetClientSendLog("Error: Usage 'zones [all | active | <1..64>]'");
  }
}


void toTelnetPrintSingleZone(int zoneNum) {
  const ZoneStatus& z = currentPanelStatus.zones[zoneNum];

  char partList[24] = "";
  int pos = 0;
  for (int p = 1; p <= 8; p++) {
    if (currentPanelStatus.partitions[p].allocatedZones[zoneNum]) {
      pos += snprintf(partList + pos, sizeof(partList) - pos, "%sP%d", (pos > 0) ? "," : "", p);
    }
  }
  if (pos == 0) {
    snprintf(partList, sizeof(partList), "-");
  }

  char line[128];
  snprintf(line, sizeof(line), "Z%02d [%-12s] (%-5s) | V:%-7s | T:%-3s | B:%-3s | SB:%-3s",
           zoneNum,
           (z.zoneName[0] != '\0') ? z.zoneName : "<unprogrammed>",
           partList,
           z.isViolated ? "TRIPPED" : "SECURE",
           z.isTampered ? "YES" : "NO",
           z.isBypassed ? "YES" : "NO",
           z.isStayBypassed ? "YES" : "NO");
  toTelnetClientSendLog(line);
}


void toTelnetPrintPartitions() {
  toTelnetClientSendLog("=== PARTITION ALLOCATIONS ===");
  char line[160];
  for (int p = 1; p <= 8; p++) {
    const PartitionStatus& part = currentPanelStatus.partitions[p];
    char zonesStr[110] = "";
    int pos = 0;
    for (int z = 1; z <= 64; z++) {
      if (part.allocatedZones[z] && pos < (int)sizeof(zonesStr) - 6) {
        pos += snprintf(zonesStr + pos, sizeof(zonesStr) - pos, "%s%d", (pos > 0) ? "," : "", z);
      }
    }
    snprintf(line, sizeof(line), "P%d | Armed:%s Stay:%s Alarm:%s | Zones: %s",
             p,
             part.isArmed ? "Y" : "N",
             part.isStayArmed ? "Y" : "N",
             part.isAlarming ? "Y" : "N",
             (pos > 0) ? zonesStr : "none");
    toTelnetClientSendLog(line);
  }
}


void toTelnetPrintProfiles() {
  toTelnetClientSendLog("=== STAY PROFILES (BYPASS MASKS) ===");
  char line[160];
  for (int prof = 1; prof <= 4; prof++) {
    const StayProfileZones& sp = currentPanelStatus.stayProfiles[prof];
    char zonesStr[120] = "";
    int pos = 0;
    for (int z = 1; z <= 64; z++) {
      if (sp.bypassedZones[z] && pos < (int)sizeof(zonesStr) - 6) {
        pos += snprintf(zonesStr + pos, sizeof(zonesStr) - pos, "%s%d", (pos > 0) ? "," : "", z);
      }
    }
    snprintf(line, sizeof(line), "Stay Profile %d | Bypasses Zones: %s",
             prof, (pos > 0) ? zonesStr : "none");
    toTelnetClientSendLog(line);
  }
}


void toTelnetPrintMemory() {
  uint32_t freeHeap   = ESP.getFreeHeap();
  uint32_t maxBlock   = ESP.getMaxFreeBlockSize();
  uint8_t  fragPct    = ESP.getHeapFragmentation();
  uint32_t freeStack  = ESP.getFreeContStack(); // Out of 4096 bytes total stack

  // Approximate total usable user heap on ESP8266 (~48 KB = 49152 bytes)
  constexpr uint32_t approxTotalHeap = 49152;
  uint8_t heapUsedPct  = (freeHeap < approxTotalHeap) ? (((approxTotalHeap - freeHeap) * 100) / approxTotalHeap) : 0;
  uint8_t stackUsedPct = (freeStack < 4096) ? (((4096 - freeStack) * 100) / 4096) : 0;

  char line[128];
  toTelnetClientSendLog("--- ESP8266 MEMORY & STACK ---");

  snprintf(line, sizeof(line), "Heap:  %u B free (~%u%% used) | Max Block: %u B | Frag: %u%%",
           freeHeap, heapUsedPct, maxBlock, fragPct);
  toTelnetClientSendLog(line);

  snprintf(line, sizeof(line), "Stack: %u B free / 4096 B (%u%% used)",
           freeStack, stackUsedPct);
  toTelnetClientSendLog(line);

  snprintf(line, sizeof(line), "Flash: %u B sketch used / %u B free | CPU: %u MHz | Uptime: %lu s",
           ESP.getSketchSize(), ESP.getFreeSketchSpace(), ESP.getCpuFreqMHz(), millis() / 1000);
  toTelnetClientSendLog(line);
}


void utilCliFormatEspTime(char* outBuf, size_t bufSize) {
  time_t now = time(nullptr);
  if (now < 100000) {
    snprintf(outBuf, bufSize, "UNSYNCED (NTP pending)");
    return;
  }
  struct tm* t = localtime(&now);
  snprintf(outBuf, bufSize, "%04d-%02d-%02d %02d:%02d:%02d",
           t->tm_year + 1900, t->tm_mon + 1, t->tm_mday,
           t->tm_hour, t->tm_min, t->tm_sec);
}


void utilCliFormatPanelTime(char* outBuf, size_t bufSize) {
  const PanelDateTime& clk = currentPanelStatus.panelClock;
  char datePart[16];
  char timePart[16];

  if (clk.isDateValid) {
    snprintf(datePart, sizeof(datePart), "20%02u-%02u-%02u", clk.year, clk.month, clk.day);
  } else {
    snprintf(datePart, sizeof(datePart), "INVALID-DATE");
  }

  if (clk.isTimeValid) {
    snprintf(timePart, sizeof(timePart), "%02u:%02u:%02u", clk.hour, clk.minute, clk.second);
  } else {
    snprintf(timePart, sizeof(timePart), "INVALID-TIME");
  }

  snprintf(outBuf, bufSize, "%s %s", datePart, timePart);
}


void utilLogSystemState() {
  const char* stateName = "UnknownState";

  switch (currentSystemState) {
    case SystemState::BootDiscovery:          stateName = "BootDiscovery";          break;
    case SystemState::InitialAuth:            stateName = "InitialAuth";            break;
    case SystemState::SyncDirectory:          stateName = "SyncDirectory";          break;
    case SystemState::SyncSettings:           stateName = "SyncSettings";           break;
    case SystemState::SyncZones:              stateName = "SyncZones";              break;
    case SystemState::Heartbeat:              stateName = "Heartbeat";              break;
    case SystemState::AcknowledgeLog:         stateName = "AcknowledgeLog";         break;
    case SystemState::AcknowledgeReport:      stateName = "AcknowledgeReport";      break;
    case SystemState::AuthenticationFailed:   stateName = "AuthenticationFailed";   break;
    case SystemState::AuthenticationRequired: stateName = "AuthenticationRequired"; break;
    case SystemState::DebugMode:              stateName = "DebugMode";              break;
    case SystemState::SyncTime:               stateName = "SyncTime";               break;
  }

  char logBuf[64];
  snprintf(logBuf, sizeof(logBuf), "System State: %s", stateName);
  toTelnetClientSendLog(logBuf);
}
