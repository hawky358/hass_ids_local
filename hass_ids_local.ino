// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// Copyright (c) 2026 hawky358 (https://github.com/hawky358)
// Commercial licensing: see README

#include <Arduino.h>
#include <ArduinoOTA.h>
#include <PubSubClient.h> 
#include <sys/time.h>
#include "secrets.h"
#include "board_compat.h"




// #define DEBUG_MODE // Comment out to strip Telnet server & debug logging in production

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

constexpr int MaxZones        = 64;
constexpr int MaxPartitions   = 8;
constexpr int MaxStayProfiles = 4;
constexpr int MaxPgms         = 16;


// ============================================================================
//  INBOUND PROTOCOL CONFIGURATION (PANEL -> ESP)
// ============================================================================

namespace PanelRxProtocol { //From panel
  
  namespace Common {
    constexpr byte SofMarker              = 0x53; // 'S'
    constexpr byte EOFMarker              = 0x64; // 'd'
    constexpr byte MinFrameLength         = 9;
    constexpr int SofMarkerOffset         = 0;
    constexpr int MsgTypeOffset           = 1;    // Frame identifier position ('R', 'W', etc.)
    constexpr int SequenceNumberOffset    = 2;    // Rolling nonce tracking token position
    constexpr int PayloadLengthOffset     = 3;    // Internal data stream block size indicator
    constexpr int CommandTypeOffset       = 4;    // Primary category marker ('D', 'A', etc.)
    constexpr int CommandCodeOffset       = 5;    // Specific action sub-token marker ('i', 'd', etc.)
  }
  
  
  namespace DiscoverInitFrame {
    constexpr byte MsgType              = 0x52; // 'R' (Read Response)
    constexpr byte CommandType          = 0x44; // 'D'
    constexpr byte CommandCode          = 0x69; // 'i'
    constexpr int StatusByteOffset      = 6;
    constexpr int ProfileTextOffset     = 7;
    constexpr int ProfileTextLen        = 8;
  }
  

  namespace DiscoverPartitionsFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x70; // 'p'
    constexpr int ZoneMaskOffset = 6;    // Bytes 6..13: 8-byte (64-bit) LSB-first zone allocation bitmask (Zones 1..64)
    constexpr int ZoneMaskBytes  = 8;    // 8 bytes x 8 bits = 64 zones
    constexpr int PartitionCount = 8;    // Valid 1-indexed partitions (1..8)
  }



  namespace DiscoverStayProfilesFrame {
    constexpr byte MsgType         = 0x52; // 'R' (Read Response)
    constexpr byte CommandType     = 0x44; // 'D'
    constexpr byte CommandCode     = 0x73; // 's'
    constexpr int ZoneMaskOffset   = 6;    // Start of the 8-byte (64-zone) bypass bitmask
    constexpr int ZoneMaskByteLen  = 8;    // 8 bytes x 8 bits = 64 zones
  }



  namespace DiscoverZonesFrame {
    constexpr byte MsgType        = 0x52; // 'R' (Read Response)
    constexpr byte CommandType    = 0x44; // 'D'
    constexpr byte CommandCode    = 0x5A; // 'Z'
    constexpr int ZoneIndexOffset = 6;    // Index where the Zone ID byte lives
    constexpr int NameTextOffset  = 7;    // Index where the ASCII text row begins
    constexpr int NameTextLen     = 12;   // Fixed length of the text string slot
  }

  namespace DiscoverLogFrame {
    constexpr byte MsgType            = 0x52; // 'R'
    constexpr byte CommandType        = 0x44; // 'D'
    constexpr byte CommandCode        = 0x4C; // 'L'
    constexpr byte EmptyLength        = 0x03; // 3 payload bytes ('D' + 'L' + 0x00)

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
  namespace NegativeAckFrame {   
    constexpr byte MsgType        = 0x48; // 'H' 
    constexpr byte CommandType   = 0x4E;  // 'N'
    constexpr byte CommandCode   = 0x05; 
  }

  namespace DiscoverReportsAvailableFrame {
    constexpr byte MsgType            = 0x72; // 'r' (Inbound Contact ID report frame)
    constexpr byte CommandType        = 0x44; // 'D'
    constexpr byte CommandCode        = 0x52; // 'R' (Reports)

    // Ademco Contact 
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
  }

  namespace DiscoverDateFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x64; // 'd'
    constexpr int YearOffset     = 6;
    constexpr int MonthOffset    = 7;
    constexpr int DayOffset      = 8;
  }

  namespace DiscoverTimeFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Response)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x74; // 't'
    constexpr int HourOffset     = 6;
    constexpr int MinuteOffset   = 7;
    constexpr int SecondOffset   = 8;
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
    // Armed Nibble States
    constexpr byte StateDisarmed       = 0x00;
    constexpr byte StateArmedAway      = 0x01;
    constexpr byte StateArmedStay      = 0x02;
    constexpr byte StateExitDelay      = 0x03;
    constexpr byte StateEntryDelay     = 0x04;
  }

  namespace ZoneStatusFrame {
    constexpr byte MsgType          = 0x52; // 'R' (Read Response)
    constexpr byte CommandType      = 0x53; // 'S' (Status)
    constexpr byte CommandCode      = 0x55; // 'U' (Zone Status Update)

    constexpr int MatrixStartOffset = 6;
    constexpr int MatrixTotalBytes  = 32;

    constexpr byte ViolatedMask     = 0x01; // Bit 0 (0x01): 1 = Zone Violated/Open, 0 = Closed
    constexpr byte TamperedMask     = 0x02; // Bit 1 (0x02): 1 = Zone Tampered, 0 = Normal
    constexpr byte BypassedMask     = 0x04; // Bit 2 (0x04): 1 = Zone Manually Bypassed, 0 = Normal
    // NOTE: Bit 3 (0x08) is currently unverified / 0x00 in captures
  }

  namespace HandshakeStatusFrame {
    constexpr byte MsgType                  = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType              = 0x41; // 'A' (Acknowledgment Category)
    constexpr byte CommandCodeAuthSuccess   = 0x01; // Security token accepted pass
    constexpr byte CommandCodeActionSuccess = 0x02; // Log record cleared success / ????This could be a General success, need to check if relevant???)'
  }

  namespace ActionRejectedFrame {
    constexpr byte MsgType                  = 0x48; // 'H' (Handshake Status)
    constexpr byte CommandType              = 0x4E; // 'N' (Negative Acknowledgment Category)
    constexpr byte CommandCodeNotAllowed    = 0x07; // Command rejected (partition not ready / zone not bypassable)
  }



  namespace DiscoverLogEventCode {
    constexpr byte PartitionAwayArmed       = 0x00;
    constexpr byte PartitionStayArmed       = 0x01;
    constexpr byte PartitionAwayDisarmed    = 0x02;
    constexpr byte PartitionAlarmCanceled   = 0x03;
    constexpr byte PartitionAlarmTriggered  = 0x05;
    constexpr byte PartitionAlarmRestored   = 0x06;
    constexpr byte ZoneBypassedOnArm        = 0x07;
    constexpr byte AcMainsPowerFail         = 0x0D;
    constexpr byte AcMainsPowerRestored     = 0x18;
    constexpr byte DailyAutoTestReport      = 0x24;
    constexpr byte InstallerModeEntered     = 0x2D;
    constexpr byte PanelPowerUpReset        = 0x2F;
    constexpr byte PartitionStayDisarmed    = 0x36;
    constexpr byte ZoneBypassed             = 0x41;
    constexpr byte PartitionExitDelay       = 0x55;
    constexpr byte ZoneUnbypassed           = 0x57;
    constexpr byte PartitionEntryDelay      = 0x58;
    

  }


  namespace DiscoverReportEventCode {
    constexpr uint16_t BurglaryZoneAlarm          = 130; // Unconfirmed
    constexpr uint16_t InteriorBurglaryZoneAlarm  = 132; // Unconfirmed
    constexpr uint16_t EntryExitBurglaryZoneAlarm = 134;
    constexpr uint16_t PerimeterBurglaryZoneAlarm = 136;
    constexpr uint16_t Tamper                     = 137; // Unconfirmed
    constexpr uint16_t SystemBatteryLowRestore    = 302; // Unconfirmed
    constexpr uint16_t AwayArmDisarmOffsetUser    = 400;
    constexpr uint16_t AwayArmDisarmUser          = 401;
    constexpr uint16_t AlarmCanceledByUser        = 406;
    constexpr uint16_t KeyswitchRemoteArmDisarm   = 409;
    constexpr uint16_t StayArmDisarmOffsetUser    = 441;
  }

  namespace ActionRejectionReason {
    enum Reason : uint8_t {
      NotReadyOrAllowed,
      InvalidPinOrDenied
    };
  }

}


// ============================================================================
//  OUTBOUND PROTOCOL CONFIGURATION (ESP -> PANEL)
// ============================================================================
namespace PanelTxProtocol {

  namespace Common {
    constexpr byte SofMarker              = 0x53; // 'S'
    constexpr byte EOFMarker              = 0x64; // 'd'
    constexpr byte MinFrameLength         = 9;
    constexpr int SofMarkerOffset         = 0;
    constexpr int MsgTypeOffset           = 1;    // Frame identifier position ('R', 'W', etc.)
    constexpr int SequenceNumberOffset    = 2;    // Rolling nonce tracking token position
    constexpr int PayloadLengthOffset     = 3;    // Internal data stream block size indicator
    constexpr int CommandTypeOffset       = 4;    // Primary category marker ('D', 'A', etc.)
    constexpr int CommandCodeOffset       = 5;    // Specific action sub-token marker ('i', 'd', etc.)
  }
  
  namespace DiscoverInitFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x69; // 'i'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
  }


  namespace DiscoverPartitionsFrame {
    constexpr byte MsgType        = 0x52; // 'R' (Read Request)
    constexpr byte CommandType    = 0x44; // 'D'
    constexpr byte CommandCode    = 0x70; // 'p'
    constexpr byte PayloadLength  = 0x03; // 2 token bytes + 1 page index byte = 3 payload bytes
    constexpr byte PartitionCount = 8;
    constexpr int PageIndexOffset = 6;   // Index where the target block page byte is injected
  }


  namespace DiscoverStayProfilesFrame {
    constexpr byte MsgType          = 0x52; // 'R' (Read Request)
    constexpr byte CommandType      = 0x44; // 'D'
    constexpr byte CommandCode      = 0x73; // 's'
    constexpr byte PayloadLength    = 0x03; // 2 token bytes + 1 settings index byte = 3 payload bytes
    constexpr byte StayProfileCount = 4;  
    constexpr int PageIndexOffset   = 6;   // Index where the target settings page byte is injected
  }

  namespace DiscoverZonesFrame {
    constexpr byte MsgType        = 0x52; // 'R' (Read Request)
    constexpr byte CommandType    = 0x44; // 'D'
    constexpr byte CommandCode    = 0x5A; // 'Z'
    constexpr byte PayloadLength  = 0x03;
    constexpr byte ZoneCount      = 64;
    constexpr int PageIndexOffset = 6;
  }

  // Mirrors the zone name read reply. The panel answers 'H' 'A' 0x02 when the name is stored.
  namespace ZoneNameWriteFrame {
    constexpr byte MsgType       = 0x57; // 'W' (Write Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x5A; // 'Z'
    constexpr byte PayloadLength = 0x0F; // 2 token bytes + 1 zone index byte + 12 name bytes = 15 payload bytes
    constexpr int ZoneIndexOffset = 6;
    constexpr int NameTextOffset  = 7;
    constexpr int NameTextLen     = 12;  // Space padded, or 0xFF across all 12 bytes for "no name"
  }

  namespace DiscoverLogFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x4C; // 'L'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
  }

  namespace DiscoverReportsFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x52; // 'R'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
  }



  namespace DiscoverPanelStatusFrame {
    constexpr byte MsgType       = 0x52;   // 'R' (Read Request)
    constexpr byte CommandType   = 0x53;   // 'S' (Status)
    constexpr byte CommandCode   = 0x4E;   // 'N'
    constexpr byte PayloadLength = 0x02;   // Rigid 2-byte command header (no parameters)
  }

  namespace DiscoverZoneStatusFrame {
    constexpr byte MsgType       = 0x52;  // 'R' (Read Request)
    constexpr byte CommandType   = 0x53;  // 'S' (Status)
    constexpr byte CommandCode   = 0x55;  // 'U' (Zone Status Update)
    constexpr byte PayloadLength = 0x02;  // Rigid 2-byte command header (no parameters)
  }


  namespace DiscoverDateFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x64; // 'd'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
  }

  namespace DiscoverTimeFrame {
    constexpr byte MsgType       = 0x52; // 'R' (Read Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x74; // 't'
    constexpr byte PayloadLength = 0x02;
  }


  namespace AuthChallengeFrame {
    constexpr byte MsgType       = 0x43; // 'C' (Challenge Format)
    constexpr byte CommandType   = 0x41; // 'A'
    constexpr byte CommandCode   = 0x53; // 'S'
    constexpr byte PayloadLength = 0x08; // 2 token bytes + 6 key bytes = 8 payload bytes
    constexpr int KeyStartOffset = 6;    // Index where the 6-byte cryptographic key payload begins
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
  }

  namespace ArmCommandFrame {
    constexpr byte MsgType          = 0x57; // 'W' (Write Request)
    constexpr byte CommandType      = 0x41; // 'A'
    constexpr byte CommandCode      = 0x41; // 'A'
    constexpr byte PayloadLength    = 0x0A; // Exactly 10 payload data bytes follow
    constexpr int PinStartOffset    = 6;    // Index where the 6-byte scrambled PIN block begins
    constexpr int PartitionOffset   = 12;   // Index for the partition target parameter byte
    constexpr int ModeByteOffset    = 13;   // Index for the armed state profile configuration byte

    namespace ArmMode {
      constexpr byte Disarm             = 0x00;
      constexpr byte Away               = 0x01;
      constexpr byte StayBase           = 0x02; // Lower nibble for Stay Arm (0x12..0x42)
      constexpr int  ProfileShift       = 4;    // Upper nibble carries Stay Profile (1..4)
      constexpr int  MinStayProfile     = 1;
      constexpr int  MaxStayProfile     = MaxStayProfiles;
      constexpr int  DefaultStayProfile = 1;
    }
  }


  namespace LogAckFrame {
    constexpr byte MsgType       = 0x57; // 'W' (Write Request)
    constexpr byte CommandType   = 0x44; // 'D'
    constexpr byte CommandCode   = 0x4C; // 'L'
    constexpr byte PayloadLength = 0x02; // Exactly 2 payload data bytes follow
  }

  namespace ReportAckFrame {
    constexpr byte MsgType        = 0x48; // 'H'
    constexpr byte CommandType    = 0x41; // 'A'
    constexpr byte CommandCode    = 0x02; // Clear/Acknowledge event parameter
    constexpr byte PayloadLength  = 0x02; // Exactly 2 payload data bytes follow
  }


  namespace BypassCommandFrame {
    constexpr byte MsgType          = 0x57; // 'W' (Write Request)
    constexpr byte CommandType      = 0x41; // 'A'
    constexpr byte CommandCode      = 0x42; // 'B' (Bypass Allocation)
    constexpr byte PayloadLength    = 0x0A; // Exactly 10 payload data bytes follow
    constexpr int PinStartOffset    = 6;    // Index where the 6-byte scrambled PIN block begins
    constexpr int ZoneOffset        = 12;   // Index for the zone target parameter byte
    constexpr int ActionOffset      = 13;   // Index for the bypass true/false execution flag

    namespace BypassAction {
      constexpr byte Unbypass = 0x00;
      constexpr byte Bypass   = 0x01;
    }
  }


    namespace PgmOutputCommandFrame {
    constexpr byte MsgType          = 0x57; // 'W' (Write Request)
    constexpr byte CommandType      = 0x41; // 'A'
    constexpr byte CommandCode      = 0x4F; // 'O' (Activate Output / PGM)
    constexpr byte PayloadLength    = 0x0A;
    constexpr int PinStartOffset    = 6; 
    constexpr int OutputOffset      = 12; 
    constexpr int ActionOffset      = 13;
    constexpr int MinPgmOutputPort = 1;
    constexpr int MaxPgmOutputPort = MaxPgms;

    // ACTION MODES
    
    constexpr byte ActionOn         = 0x00;
    constexpr byte ActionOff        = 0x01;
    constexpr byte ActionPulse      = 0x02;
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
  char zoneName[PanelRxProtocol::DiscoverZonesFrame::NameTextLen + 1];
};


struct PartitionStatus {
  uint8_t partitionNumber;    // 1-indexed human partition number (1 to 8)
  byte activeStayProfile;
  bool allocatedZones[MaxZones + 1];    // 1-indexed: allocatedZones[1] corresponds to Zone 1 (index 0 unused)
  bool isAlarming;
  bool isArmed;
  bool isStayArmed;
  bool isExitDelay;
  bool isEntryDelay;
  bool hasZones() const {
    for (int z = 1; z <= MaxZones; z++) {
      if (allocatedZones[z]) {
        return true;
      }
    }
    return false;
  }
};


struct StayProfileZones {
  uint8_t stayProfileNumber;  // 1-indexed human stay profile number (1 to 4)
  bool bypassedZones[MaxZones + 1];     // 1-indexed: bypassedZones[1] corresponds to Zone 1 (index 0 unused)
};


struct PgmOutputStatus {
  bool configured;
  bool isPulse;   // true = Pulse (default), false = Latch
  bool isOn;      // Latched state (always stays false in Pulse mode so switch bounces back)
  char name[24];
};


struct AlarmPanelStatus {
  PanelDateTime panelClock;
  char panelModelCode[PanelRxProtocol::DiscoverInitFrame::ProfileTextLen + 1];
  bool hasAcTrouble;
  bool hasSirenTrouble;
  bool hasBatteryTrouble;
  bool hasTamperTrouble;
  ZoneStatus zones[MaxZones + 1];               // 1-indexed: zones[1] corresponds to Zone 1 (index 0 unused)
  PartitionStatus partitions[MaxPartitions + 1];      // 1-indexed: partitions[1] corresponds to Partition 1 (index 0 unused)
  StayProfileZones stayProfiles[MaxStayProfiles + 1];   // 1-indexed: stayProfiles[1] corresponds to Stay Profile 1 (index 0 unused)
  PgmOutputStatus pgms[MaxPgms + 1]; // 1-based indexing (1..16)
  bool panelLinkUp;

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


struct PanelPendingAction {
  char action[64]; // Set when command is sent (e.g., "Arm Partition 1", "Bypass Zone 12")
  char error[64];  // Set only if the panel rejects it (e.g., "Not ready or not allowed")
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
  NegativeAck,               // 4E 05 ('N', 0x05) response
  ReportsDetail,
  Normal,                     // 44 4C 00 ('D''L', 0x00) response
  AlertEvent,                 // 44 4C ('D''L') with zone flags
  ZoneStatus,                 // 53 55 ('S''U') response (Zone Update)
  AuthSuccess,                // 41 01 ('A', 0x01) response
  ActionSuccess,                 // 57 44 4C ('W''D''L') response
  UnknownRejection,
  Invalid,
  UnknownResponse,
  ActionRejected,
  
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

constexpr int panelRXBufferSize = 64;
constexpr int panelTXBufferSize = 64;

constexpr unsigned long frameTimeoutMs = 5;
constexpr unsigned long lockTimeoutMs = 350;
constexpr unsigned long busIdleTimeoutMs = 50;
constexpr unsigned long authTimeoutMs = 250;
constexpr unsigned long discoveryIntervalMs = 2000;
constexpr unsigned long heartbeatIntervalMs = 250;
constexpr unsigned long stateWatchDogTimeoutMs = 10000;
constexpr unsigned long panelLinkWatchdogCheckIntervalMs = 1000;
constexpr unsigned long panelLinkTimeoutMs = 15000; 

// ----------------------------------------------------------------------------
//  Bus Runtime & State Machine Tracking
// ----------------------------------------------------------------------------

byte rxBuffer[panelRXBufferSize];
int rxIndex = 0;
unsigned long lastByteReceivedTimeMs = 0;
unsigned long lastValidFrameTimeMs = 0;   // Last checksum-valid, recognised panel frame (drives panel_link)
byte lastTxFrame[panelTXBufferSize];
int  lastTxFrameLength = 0;
byte globalESPSequence = 0x00;     // Counter loops continuously from 0x00 to 0x0F
bool waitingForPanelResponse = false; 
unsigned long lastFrameSentTimeMs = 0;
unsigned long lastHeartbeatTimeMs = 0;

SystemState currentSystemState = SystemState::BootDiscovery;
SystemState postAuthReturnState = SystemState::Heartbeat;
HeartbeatStep nextHeartbeatStep = HeartbeatStep::DiscoverLog;
byte syncBlockPageIndex = 0x00;  
bool directoryPageSyncComplete = false;
bool settingsPageSyncComplete = false;
bool zoneSyncNeedsAuthNext = true;
bool zonePageSyncComplete  = false;
bool resyncRequested = false;
bool mqttHassWipeBeforePublish = false;
AlarmPanelStatus currentPanelStatus;
PanelLogEvent pendingLogEvent;
PanelContactIdReport pendingCidReport;

PanelPendingAction pendingAction;

// Zone rename: queued by the "rename" command, carried out from loop()
int  renameZoneNumber = 0;             // 0 = nothing queued
char renameZoneText[PanelTxProtocol::ZoneNameWriteFrame::NameTextLen + 1];
bool captureReplies = false;           // While true, replies go to capturedReply and skip the normal handlers
byte capturedReply[panelRXBufferSize];
int  capturedReplyLength = 0;
constexpr unsigned long capturedReplyTimeoutMs = 500;
constexpr unsigned long zoneNameWriteTimeoutMs = 1500;
constexpr unsigned long zoneNameSettleMs       = 300;


// ----------------------------------------------------------------------------
//  Network, MQTT & Telnet Services
// ----------------------------------------------------------------------------

constexpr char otaName[] = "IDS_Local";
WiFiClient espClient;           
PubSubClient mqttClient(espClient); 
bool telnetQuietMode = false;
bool mqttReady = false;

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
char mqttJsonBuf[mqttJsonBufferSize];

constexpr char hass_node_id_prefix[] = "ids_local";
constexpr char hass_friendly_name_prefix[] = "ids_local"; 
bool mqttHassDiscoveryDirty = false;
int  mqttHassDiscoveryStep  = 0;
char hass_node_id[48];
char hass_friendly_name[64];

// ----------------------------------------------------------------------------
//  Time & NTP Synchronization
// ----------------------------------------------------------------------------

constexpr long maxClockDriftSeconds = 60;
constexpr unsigned long initialPanelClockCheckIntervalMs   = 60 * 1000;
constexpr unsigned long postSyncPanelClockCheckIntervalMs = 10 * 60 * 1000;
unsigned long panelClockCheckIntervalMs = initialPanelClockCheckIntervalMs;
unsigned long lastPanelClockCheckTimeMs = 0;
bool espClockHasFirstSync = false; 
bool panelClockRequiresSync = false;


// ----------------------------------------------------------------------------
//  Debugging memory tracker (Watermarks)
// ----------------------------------------------------------------------------

uint32_t minFreeHeap = 0xFFFFFFFF, minMaxBlock = 0xFFFFFFFF;


// ============================================================================
//  4. INITIALIZATION & MAIN LOOP
// ============================================================================

void setup() {
  initWiFiNetwork();
  initMqttService();
  initOTAService();
  initTelnetServer();
  initTimeSyncService();
  initPanelBusSerial();
  initPgmOutputConfigs();
}


void loop() {
  ArduinoOTA.handle();
  unsigned long now = millis();
  utilSynchroniseEspClock();
  panelEngineMaintainInterlock(now);
  utilMaintainTelnetServer();
  panelEngineCheckInboundTraffic(now);
  fromTelnetProcessCommands();
  panelEngineStateMachine(now);
  panelEngineStateWatchdog(now);
  mqttMaintainConnection(now);
  panelEngineHandleZoneRename();
  panelEngineMessageHandler(now);
  mqttProcessHassDiscovery();
  panelEnginePanelLinkWatchdog();
  utilTrackHeap(now);
}


// Applies the optional static IP from secrets.h. DHCP is used if it is not defined, blank or invalid.
void initStaticIp() {
#ifdef WIFI_STATIC_IP
  IPAddress ip, gateway, subnet, dns;
  if (!ip.fromString(WIFI_STATIC_IP) ||
      !gateway.fromString(WIFI_GATEWAY) ||
      !subnet.fromString(WIFI_SUBNET)) {
    return;
  }
  if (!dns.fromString(WIFI_DNS)) {
    dns = gateway;
  }
  WiFi.config(ip, gateway, subnet, dns);
#endif
}


void initWiFiNetwork() {
  WiFi.persistent(false);
  compatSetWifiHostnameAndStaMode(otaName);
  compatDisableWiFiSleep();
  initStaticIp();
  WiFi.begin(wifi_ssid, wifi_password); 
}


void initOTAService() {
  ArduinoOTA.setHostname(otaName);
    if (otaPassword[0] != '\0') {
    ArduinoOTA.setPassword(otaPassword);
  }
  ArduinoOTA.begin();
}




void initPanelBusSerial() {
  compatInitPanelSerial();
}


void initTimeSyncService() {
  configTime(0, 0, ntpServerName);
  setenv("TZ", posixTimezone, 1);
  tzset();
}



void initMqttService() {
  snprintf(hass_node_id, sizeof(hass_node_id), "%s_%s", hass_node_id_prefix, hass_node_id_suffix);
  snprintf(hass_friendly_name, sizeof(hass_friendly_name), "%s_%s", hass_friendly_name_prefix, hass_friendly_name_suffix);
  mqttClient.setServer(mqtt_server, mqtt_port);
  mqttClient.setBufferSize(mqttClientBufferSize);
  mqttClient.setCallback(mqttOnMessageReceived);
  mqttClient.setKeepAlive(22);
  mqttClient.setSocketTimeout(2);
  compatSetSocketClientTimeoutMs(espClient, 1500);

}


void initPgmOutputConfigs() {
  if (userPgmOutputs[0] == '\0') {
    return;
  }
  for (int i = 1; i <= MaxPgms; i++) {
    currentPanelStatus.pgms[i].configured = false;
    currentPanelStatus.pgms[i].isPulse    = true;
    currentPanelStatus.pgms[i].isOn       = false;
    currentPanelStatus.pgms[i].name[0]    = '\0';
  }

  char scratch[512];
  strlcpy(scratch, userPgmOutputs, sizeof(scratch));

  char* entry = strtok(scratch, ",");
  while (entry != NULL) {
    while (*entry == ' ' || *entry == '\t') {
      entry++;
    }
    char* colon1 = strchr(entry, ':');
    if (colon1 != NULL) {
      *colon1 = '\0';
      int num = atoi(entry);
      char* name = colon1 + 1;
      while (*name == ' ' || *name == '\t') {
        name++;
      }

      // Check for optional second colon (":latch" or ":pulse")
      bool isPulseMode = true;
      char* colon2 = strchr(name, ':');
      if (colon2 != NULL) {
        *colon2 = '\0';
        char* modeStr = colon2 + 1;
        while (*modeStr == ' ' || *modeStr == '\t') {
          modeStr++;
        }
        size_t mLen = strlen(modeStr);
        while (mLen > 0 && (modeStr[mLen - 1] == ' ' || modeStr[mLen - 1] == '\t')) {
          modeStr[--mLen] = '\0';
        }
        if (strcasecmp(modeStr, "latch") == 0) {
          isPulseMode = false;
        }
      }

      size_t len = strlen(name);
      while (len > 0 && (name[len - 1] == ' ' || name[len - 1] == '\t')) {
        name[--len] = '\0';
      }

      if (num >= 1 && num <= MaxPgms && name[0] != '\0') {
        currentPanelStatus.pgms[num].configured = true;
        currentPanelStatus.pgms[num].isPulse    = isPulseMode;
        strlcpy(currentPanelStatus.pgms[num].name, name, sizeof(currentPanelStatus.pgms[num].name));
        utilSanitizeJsonText(currentPanelStatus.pgms[num].name);
      }
    }
    entry = strtok(NULL, ",");
  }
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
      if (waitingForPanelResponse) {
        return;
      }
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


void panelEnginePanelLinkWatchdog() {
  static unsigned long lastPanelLinkWatchdogCheckMs = 0;
  unsigned long now = millis();

  if (now - lastPanelLinkWatchdogCheckMs < panelLinkWatchdogCheckIntervalMs) {
    return;
  }

  lastPanelLinkWatchdogCheckMs = now;

  if (lastValidFrameTimeMs == 0) {
    return;
  }

  bool linkstate = (now - lastValidFrameTimeMs < panelLinkTimeoutMs);
  if (linkstate == currentPanelStatus.panelLinkUp) {
    return;
  }

  currentPanelStatus.panelLinkUp = linkstate;
  mqttQuickStatusDirty = true;

  toTelnetClientSendLog(linkstate ? "PANEL: Serial link to panel established/restored."
                           : "PANEL: WARNING - Serial link to panel lost!");
}


void panelEngineDoFullResync() {
  syncBlockPageIndex        = 0x00;
  directoryPageSyncComplete = false;
  settingsPageSyncComplete  = false;
  zonePageSyncComplete      = false;
  zoneSyncNeedsAuthNext     = true;
  waitingForPanelResponse   = false;
  resyncRequested           = false;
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
    syncBlockPageIndex = 0x00;
    if (telnetQuietMode) {
      return;
    }
    toTelnetClientSendLog("BOOT ENGINE: Directory Profile Sync Complete (Pages 0-7 loaded). Moving to SystemState::SyncSettings.");
    return;
  }
  if (waitingForPanelResponse) {
    return;
  }
  toPanelRequestDirectoryPage();
}


void panelEngineHandleStayProfileSync() {
  if (settingsPageSyncComplete) {
    currentSystemState = SystemState::SyncZones; 
    syncBlockPageIndex = 0x00; 
    toTelnetClientSendLog("BOOT ENGINE: Stay Profile Sync Complete (Pages 0-3 processed). Moving to SystemState::SyncZones.");
    return;
  }
  if (waitingForPanelResponse) {
    return;
  }
  toPanelRequestSettingsPage();
}


void panelEngineHandleZoneSync() {
  if (zonePageSyncComplete) {
    currentSystemState = SystemState::Heartbeat; 
    syncBlockPageIndex = 0x00;
    if (telnetQuietMode) {
      return;
    }
    toTelnetClientSendLog("BOOT ENGINE: Zone Text Sync Complete (Pages 00-3F processed). Moving to SystemState::Heartbeat!");
    return;
  }
  if (waitingForPanelResponse) {
    return;
  }

  if (zoneSyncNeedsAuthNext) {
    toPanelQueueAuthChallenge();
    zoneSyncNeedsAuthNext = false; 
    return;
  } 

  toPanelRequestZonePage();
  zoneSyncNeedsAuthNext = true;

}


void panelEngineHandleHeartbeat(unsigned long now) {
  if (waitingForPanelResponse) {
    return;
  }
  if (resyncRequested) {
    panelEngineDoFullResync();
    return;
  }
  if (now - lastHeartbeatTimeMs < heartbeatIntervalMs) {
    return;
  }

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


void panelEngineManageTimeSync(unsigned long now) {
  static bool timeQuerySent = false;
  
  if (!espClockHasFirstSync) {
    return;
  }
  if (waitingForPanelResponse) {
    return;
  }

  if (panelClockRequiresSync) {
    toPanelSendTimeUpdate();
    panelClockRequiresSync = false;
    return;
  }


  if (currentSystemState == SystemState::SyncTime) {
    if (!currentPanelStatus.panelClock.isDateValid || timeQuerySent) {
      timeQuerySent = false;
      currentSystemState = SystemState::Heartbeat;
      return;
    }
    timeQuerySent = true;
    toPanelSendTimeSyncQuery();
    return;
  }

  if (now - lastPanelClockCheckTimeMs <= panelClockCheckIntervalMs) {
    return;
  }

  lastPanelClockCheckTimeMs = now;
  currentPanelStatus.panelClock.isTimeValid = false;
  currentPanelStatus.panelClock.isDateValid = false;
  currentSystemState = SystemState::SyncTime;
  timeQuerySent = false;
  toPanelSendDateSyncQuery();
  
}


void panelEngineMessageHandler(unsigned long now) {

  // Drain pending 44 4C (DL) Log Event
  if (pendingLogEvent.summary[0] != '\0') {
    mqttBuildLogEventJson(pendingLogEvent, mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) {
      mqttClient.publish(topic_alarm_event, mqttJsonBuf);
    }
    memset(&pendingLogEvent, 0, sizeof(PanelLogEvent));
  }

  // Drain pending 44 52 (DR) Contact ID Report
  if (pendingCidReport.summary[0] != '\0') {
    mqttBuildReportEventJson(pendingCidReport, mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) {
      mqttClient.publish(topic_alarm_event, mqttJsonBuf);
    }
    memset(&pendingCidReport, 0, sizeof(PanelContactIdReport));
  }

  // Drain pending Action Rejected error (4E 07)
  if (pendingAction.error[0] != '\0') {
    mqttBuildActionErrorJson(pendingAction, mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) {
      mqttClient.publish(topic_alarm_event, mqttJsonBuf);
    }
    memset(&pendingAction, 0, sizeof(PanelPendingAction));
  }


  if (mqttQuickStatusDirty || (now - mqttLastQuickStatusPublishMs >= mqttQuickStatusSendIntervalMs)) {
    mqttBuildQuickStatusJson(mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) {
      mqttClient.publish(topic_alarm_status, mqttJsonBuf, true);
    }
    mqttQuickStatusDirty = false;
    mqttLastQuickStatusPublishMs = now;
  }

  // On-demand / Post-Sync Details Snapshot
  if (mqttDetailStatusDirty) {
    mqttBuildDetailsJson(mqttJsonBuf, sizeof(mqttJsonBuf));
    toTelnetClientSendLog(mqttJsonBuf);
    if (mqttReady) {
      mqttClient.publish(topic_alarm_details, mqttJsonBuf, true);
    }
    mqttDetailStatusDirty = false;
  }

}


void panelEngineCheckInboundTraffic(unsigned long now) {
  namespace Common = PanelRxProtocol::Common;

  byte temporaryRxStorage[panelRXBufferSize];
  int freshBytesCount = fromPanelReceiveData(temporaryRxStorage, panelRXBufferSize);

  for (int i = 0; i < freshBytesCount; i++) {
    if (rxIndex == 0 && temporaryRxStorage[i] != Common::SofMarker) {
      continue;
    }

    if (rxIndex < panelRXBufferSize) {
      rxBuffer[rxIndex] = temporaryRxStorage[i];
      rxIndex++;
    }
    lastByteReceivedTimeMs = now;

    if (rxIndex > Common::PayloadLengthOffset) {
      int expectedLen = utilCalculateFrameSize(rxBuffer);
      if (expectedLen > 0 &&
          expectedLen <= panelRXBufferSize &&
          rxIndex == expectedLen &&
          rxBuffer[rxIndex - 1] == Common::EOFMarker) {
        utilLogRawFrame("<-- fromPANEL: ", rxBuffer, rxIndex);
        fromPanelProcessFrame(rxBuffer, rxIndex);
        rxIndex = 0;
      }
    }
  }

  if (rxIndex > 0 && (now - lastByteReceivedTimeMs > frameTimeoutMs)) {
    utilLogRawFrame("<-- fromPANEL: ", rxBuffer, rxIndex);
    fromPanelProcessFrame(rxBuffer, rxIndex);
    rxIndex = 0;
  }
}


void panelEngineMaintainInterlock(unsigned long now) {
  if (!waitingForPanelResponse) {
    return;
  }

  unsigned long timeout = (currentSystemState == SystemState::BootDiscovery) 
                          ? discoveryIntervalMs 
                          : lockTimeoutMs;

  if (now - lastFrameSentTimeMs >= timeout) {
    waitingForPanelResponse = false;
    toTelnetClientSendLog("!!!!!!!!!!!!!!!!interlock timeout!!!!!!!!!");
  }
}


void panelEngineWaitForBusIdle() {
  unsigned long start = millis();
  while (millis() - start <= busIdleTimeoutMs) {
    yield();
    panelEngineCheckInboundTraffic(millis());
    if (!waitingForPanelResponse) {
      return;
    }   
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

// ----------------------------------------------------------------------------
//  Zone Rename (writes the name into the panel's own memory)
// ----------------------------------------------------------------------------

bool panelEngineWaitForCapturedReply(unsigned long timeoutMs) {
  unsigned long start = millis();
  while (capturedReplyLength == 0 && millis() - start < timeoutMs) {
    delay(1);
    panelEngineCheckInboundTraffic(millis());
  }
  waitingForPanelResponse = false;
  return capturedReplyLength > 0;
}


bool panelEngineCapturedReplyIs(PanelResponseType expected) {
  return capturedReplyLength > 0 &&
         fromPanelDecodeResponse(capturedReply, capturedReplyLength) == expected;
}


bool panelEngineCaptureAuth() {
  toPanelSendAuthChallenge();
  panelEngineWaitForCapturedReply(capturedReplyTimeoutMs);
  return panelEngineCapturedReplyIs(PanelResponseType::AuthSuccess);
}


// Leaves the zone's name frame in capturedReply. Reads are safe to retry.
bool panelEngineCaptureZoneName(int zoneNum) {
  for (int attempt = 0; attempt < 3; attempt++) {
    if (!panelEngineCaptureAuth()) {
      continue;
    }
    syncBlockPageIndex = zoneNum - 1;
    toPanelRequestZonePage();
    syncBlockPageIndex = 0x00;
    panelEngineWaitForCapturedReply(capturedReplyTimeoutMs);
    if (panelEngineCapturedReplyIs(PanelResponseType::ZoneData) &&
        capturedReply[PanelRxProtocol::Common::PayloadLengthOffset] == PanelTxProtocol::ZoneNameWriteFrame::PayloadLength &&
        capturedReply[PanelRxProtocol::DiscoverZonesFrame::ZoneIndexOffset] == zoneNum - 1) {
      return true;
    }
  }
  return false;
}


bool panelEngineCaptureIsDisarmed() {
  toPanelSendDiscoverPanelStatus();
  panelEngineWaitForCapturedReply(capturedReplyTimeoutMs);
  if (!panelEngineCapturedReplyIs(PanelResponseType::PanelStatus) ||
      capturedReplyLength < PanelRxProtocol::DiscoverPanelStatusFrame::SystemTrouble2Offset + 1) {
    return false;
  }
  fromPanelParseDiscoverPanelStatus(capturedReply, capturedReplyLength);
  for (int p = 1; p <= MaxPartitions; p++) {
    if (currentPanelStatus.partitions[p].isArmed || currentPanelStatus.partitions[p].isAlarming) {
      return false;
    }
  }
  return true;
}


// Returns NULL on success, or the reason it failed. The write is sent once and never retried.
const char* panelEngineRenameZone(int zoneNum, const char* newName) {
  namespace WriteFrame = PanelTxProtocol::ZoneNameWriteFrame;

  byte nameBytes[WriteFrame::NameTextLen];
  size_t nameLength = strlen(newName);
  memset(nameBytes, nameLength > 0 ? ' ' : 0xFF, sizeof(nameBytes));
  memcpy(nameBytes, newName, nameLength);

  if (!panelEngineCaptureZoneName(zoneNum)) {
    return "Could not read the current name, nothing changed";
  }

  bool alreadyStored = memcmp(capturedReply + PanelRxProtocol::DiscoverZonesFrame::NameTextOffset,
                              nameBytes, sizeof(nameBytes)) == 0;
  if (!alreadyStored) {
    if (!panelEngineCaptureIsDisarmed()) {
      return "Disarm the alarm first, nothing changed";
    }
    if (!panelEngineCaptureAuth()) {
      return "Panel login failed, nothing changed";
    }

    byte txBuffer[panelTXBufferSize];
    txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker;
    txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = WriteFrame::MsgType;
    txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = WriteFrame::PayloadLength;
    txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = WriteFrame::CommandType;
    txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = WriteFrame::CommandCode;
    txBuffer[WriteFrame::ZoneIndexOffset]                  = zoneNum - 1;
    memcpy(txBuffer + WriteFrame::NameTextOffset, nameBytes, sizeof(nameBytes));
    utilFinaliseFrame(txBuffer);
    toPanelSendData(txBuffer);

    panelEngineWaitForCapturedReply(zoneNameWriteTimeoutMs);
    bool accepted = panelEngineCapturedReplyIs(PanelResponseType::ActionSuccess);

    delay(zoneNameSettleMs);
    if (!panelEngineCaptureZoneName(zoneNum)) {
      return "Sent, but the name could not be read back";
    }
    if (memcmp(capturedReply + PanelRxProtocol::DiscoverZonesFrame::NameTextOffset,
               nameBytes, sizeof(nameBytes)) != 0) {
      return accepted ? "The panel did not keep the new name" : "Rejected by panel";
    }
  }

  fromPanelParseDiscoverZones(capturedReply, capturedReplyLength);
  return NULL;
}


void panelEngineHandleZoneRename() {
  if (renameZoneNumber == 0 || currentSystemState != SystemState::Heartbeat ||
      waitingForPanelResponse || !zonePageSyncComplete || !currentPanelStatus.panelLinkUp) {
    return;
  }

  captureReplies = true;
  const char* error = panelEngineRenameZone(renameZoneNumber, renameZoneText);
  captureReplies = false;
  waitingForPanelResponse = false;

  if (error != NULL) {
    utilSetRenameError(renameZoneNumber, error);
  } else {
    mqttHassDiscoveryDirty = true;   // Entity names follow the panel
    mqttHassDiscoveryStep  = 0;
  }
  mqttDetailStatusDirty = true;
  renameZoneNumber = 0;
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
  byte txBuffer[panelTXBufferSize];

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
  byte txBuffer[panelTXBufferSize];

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

  byte txBuffer[panelTXBufferSize];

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

  byte txBuffer[panelTXBufferSize];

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
  byte txBuffer[panelTXBufferSize];
  time_t nowSeconds;
  time(&nowSeconds);
  struct tm *timeStructure = localtime(&nowSeconds);
  if (timeStructure == NULL){
    return;
  }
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

  if (currentSystemState != SystemState::AuthenticationRequired) {
    postAuthReturnState = currentSystemState;
  }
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

  utilBuildHardwareKey(txBuffer, PanelTxProtocol::AuthChallengeFrame::KeyStartOffset, panelSerialCode);

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}



void toPanelSendLogAck() {
  if (waitingForPanelResponse) {
    return;
  }

  byte txBuffer[panelTXBufferSize]; 

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::LogAckFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::LogAckFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::LogAckFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::LogAckFrame::CommandCode;

  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
   currentSystemState = SystemState::Heartbeat;
}


void toPanelSendReportAck() {
  if (waitingForPanelResponse) {
    return;
  }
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

  namespace ArmMode  = PanelTxProtocol::ArmCommandFrame::ArmMode;

  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize];

  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::ArmCommandFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::ArmCommandFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::ArmCommandFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::ArmCommandFrame::CommandCode;

  txBuffer[PanelTxProtocol::ArmCommandFrame::PartitionOffset] = partitionNum - 1;

  byte modeByte = ArmMode::Disarm;

  if (setArm) {
    if (!stayArm) {
      modeByte = ArmMode::Away;
    } else {
      int safeProfile = stayProfileNum;
      if (safeProfile < ArmMode::MinStayProfile || safeProfile > ArmMode::MaxStayProfile) {
        safeProfile = ArmMode::DefaultStayProfile; 
      }

      modeByte = (safeProfile << ArmMode::ProfileShift) | ArmMode::StayBase;
    }
  }

  txBuffer[PanelTxProtocol::ArmCommandFrame::ModeByteOffset] = modeByte;

  utilScramblePin(txBuffer, PanelTxProtocol::ArmCommandFrame::PinStartOffset, rawPin);

  utilSetPendingAction(partitionNum, setArm, stayArm, stayProfileNum);
  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendBypassCommand(int zoneNum, bool setBypass, const char* rawPin) {
  if (rawPin == NULL) {
    return;
  }
  namespace BypassAction = PanelTxProtocol::BypassCommandFrame::BypassAction;
  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize];
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]     = PanelTxProtocol::Common::SofMarker; 
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]       = PanelTxProtocol::BypassCommandFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset] = PanelTxProtocol::BypassCommandFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]   = PanelTxProtocol::BypassCommandFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]   = PanelTxProtocol::BypassCommandFrame::CommandCode;
  txBuffer[PanelTxProtocol::BypassCommandFrame::ZoneOffset] = zoneNum - 1;
  txBuffer[PanelTxProtocol::BypassCommandFrame::ActionOffset] = setBypass ? BypassAction::Bypass : BypassAction::Unbypass;
  utilScramblePin(txBuffer, PanelTxProtocol::BypassCommandFrame::PinStartOffset, rawPin);

  utilSetPendingAction(zoneNum, setBypass);
  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendPgmOutputCommand(int pgmNum, byte actionCode, const char* rawPin) {
  if (rawPin == NULL) {
    return;
  }
  if (pgmNum < PanelTxProtocol::PgmOutputCommandFrame::MinPgmOutputPort || pgmNum > PanelTxProtocol::PgmOutputCommandFrame::MaxPgmOutputPort) {
    return;
  }
  if (!currentPanelStatus.pgms[pgmNum].configured) {
    return;
  }

  toPanelQueueAuthChallenge();

  byte txBuffer[panelTXBufferSize];
  txBuffer[PanelTxProtocol::Common::SofMarkerOffset]          = PanelTxProtocol::Common::SofMarker;
  txBuffer[PanelTxProtocol::Common::MsgTypeOffset]            = PanelTxProtocol::PgmOutputCommandFrame::MsgType;
  txBuffer[PanelTxProtocol::Common::PayloadLengthOffset]      = PanelTxProtocol::PgmOutputCommandFrame::PayloadLength;
  txBuffer[PanelTxProtocol::Common::CommandTypeOffset]        = PanelTxProtocol::PgmOutputCommandFrame::CommandType;
  txBuffer[PanelTxProtocol::Common::CommandCodeOffset]        = PanelTxProtocol::PgmOutputCommandFrame::CommandCode;
  txBuffer[PanelTxProtocol::PgmOutputCommandFrame::OutputOffset] = pgmNum - 1;
  txBuffer[PanelTxProtocol::PgmOutputCommandFrame::ActionOffset] = actionCode;
  utilScramblePin(txBuffer, PanelTxProtocol::PgmOutputCommandFrame::PinStartOffset, rawPin);

  utilSetPendingAction(pgmNum, actionCode);
  utilFinaliseFrame(txBuffer);
  toPanelSendData(txBuffer);
}


void toPanelSendData(byte* txBuffer, int finalFrameSize) {

  if (txBuffer == NULL) {
    return;
  }
  if (finalFrameSize < 0) {
    finalFrameSize = utilCalculateFrameSize(txBuffer);
  }
  if (finalFrameSize <= 0) {
    return;
  }
  if (finalFrameSize > panelTXBufferSize) {
    return;
  }

  panelEngineWaitForBusIdle();
  capturedReplyLength = 0;   // Drop any late reply to an earlier frame

  utilLogRawFrame("--> toPANEL: ", txBuffer, finalFrameSize);

  memcpy(lastTxFrame, txBuffer, finalFrameSize);
  lastTxFrameLength = finalFrameSize;
  panelBusSerial.write(txBuffer, finalFrameSize);

  waitingForPanelResponse = true;
  lastFrameSentTimeMs = millis();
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
  if (!utilIsIncomingFrameValid(buffer, length)) {
    return;
  }
  if (utilIsEchoOfLastTx(buffer, length)) {
    return;   // Keep waiting for the real reply
  }

  if (captureReplies) {
    memcpy(capturedReply, buffer, length);
    capturedReplyLength = length;
    waitingForPanelResponse = false;
    lastValidFrameTimeMs = millis();
    return;
  }

  PanelResponseType responseType = fromPanelDecodeResponse(buffer, length);
  waitingForPanelResponse = false;

  // Only recognised panel frames count as a live link, not line noise.
  if (responseType != PanelResponseType::UnknownResponse) {
    lastValidFrameTimeMs = millis();
  }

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

      fromPanelParseDiscoverZones(buffer, length);

      if (syncBlockPageIndex < (PanelTxProtocol::DiscoverZonesFrame::ZoneCount - 1)) {
        syncBlockPageIndex++;
      } else {
        zonePageSyncComplete = true;
        mqttDetailStatusDirty = true;
        mqttHassDiscoveryDirty = true;
        mqttHassDiscoveryStep = 0;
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

      
    case PanelResponseType::NegativeAck:{
      fromPanelParseActionRejected(PanelRxProtocol::ActionRejectionReason::InvalidPinOrDenied);
      break;
    }


    case PanelResponseType::ReportsDetail: {
      if (currentSystemState != SystemState::Heartbeat) {
        break;
      }
      if (!mqttReady) {
        break;
      }

      PanelContactIdReport cidReport;
      if (!fromPanelParseDiscoverReport(buffer, length, cidReport)) {
        toTelnetClientSendLog("fromPANEL: [DR] Warning: Failed to parse report frame, acknowledging to advance queue.");
        currentSystemState = SystemState::AcknowledgeReport;
        break;
      }

      pendingCidReport = cidReport;
      char logLine[128];
      snprintf(logLine, sizeof(logLine), "fromPANEL: [DR CID Acct:%s] %s",
                cidReport.account, cidReport.summary);
      toTelnetClientSendLog(logLine);


      currentSystemState = SystemState::AcknowledgeReport;
      break;
    }


    case PanelResponseType::ActionRejected:
      fromPanelParseActionRejected(PanelRxProtocol::ActionRejectionReason::NotReadyOrAllowed);
      break;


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
      if (!mqttReady) {
        break;
      }

      PanelLogEvent logEvent;
      
      if (!fromPanelParseDiscoverLog(buffer, length, logEvent)) {
        toTelnetClientSendLog("fromPANEL: [DL] Warning: Failed to parse log frame, acknowledging to advance queue.");
        currentSystemState = SystemState::AcknowledgeLog;
        break;
      }

      pendingLogEvent = logEvent;
      char logLine[128];
      snprintf(logLine, sizeof(logLine), "fromPANEL: [DL 20%02u-%02u-%02u %02u:%02u:%02u] %s",
                logEvent.timestamp.year, logEvent.timestamp.month, logEvent.timestamp.day,
                logEvent.timestamp.hour, logEvent.timestamp.minute, logEvent.timestamp.second,
                logEvent.summary);
      toTelnetClientSendLog(logLine);

      currentSystemState = SystemState::AcknowledgeLog;
      break;
    }


    case PanelResponseType::AuthSuccess:{

      if (currentSystemState != SystemState::AuthenticationRequired) {
        break;
      }

      currentSystemState = postAuthReturnState;

      if (currentSystemState == SystemState::InitialAuth) {
        currentSystemState = SystemState::SyncDirectory;
        // toTelnetClientSendLog("BOOT ENGINE: Auth approved. Moving to SystemState::SyncDirectory.");
        break;
      }
        // toTelnetClientSendLog("BOOT ENGINE: Auth approved..");
      break;
    }


    case PanelResponseType::ActionSuccess:{
      utilClearPendingAction();
      if (!zonePageSyncComplete) {
        break;
      }
      currentSystemState = SystemState::Heartbeat;
      break;
    }

    case PanelResponseType::UnknownRejection:{
      currentSystemState = SystemState::AuthenticationFailed;
      
      toTelnetClientSendLog("CRITICAL ERROR: UNKNOWN PANEL REJECTION!");
      toTelnetClientSendLog("CRITICAL ERROR: System  SystemState::AuthenticationFailed .");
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
  // Match 'H' + 'N' + 0x07 -> Panel rejected action (partition not ready / zone not bypassable)
  if (msgType == PanelRxProtocol::ActionRejectedFrame::MsgType &&
      commandType == PanelRxProtocol::ActionRejectedFrame::CommandType &&
      commandCode == PanelRxProtocol::ActionRejectedFrame::CommandCodeNotAllowed) {
    return PanelResponseType::ActionRejected;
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


  if (msgType == PanelRxProtocol::NegativeAckFrame::MsgType &&
      commandType == PanelRxProtocol::NegativeAckFrame::CommandType && 
      commandCode == PanelRxProtocol::NegativeAckFrame::CommandCode) {
    
    return PanelResponseType::NegativeAck;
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
      return PanelResponseType::Normal;
    } 
    
    if (payLoadLength > PanelRxProtocol::DiscoverLogFrame::EmptyLength) {

      return PanelResponseType::AlertEvent;
    } 
    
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
    
    if (commandCode == PanelRxProtocol::HandshakeStatusFrame::CommandCodeAuthSuccess) {
      // toTelnetClientSendLog("PARSER: Security token accepted (0x01)!");
      return PanelResponseType::AuthSuccess; 
    } 
    if (commandCode == PanelRxProtocol::HandshakeStatusFrame::CommandCodeActionSuccess) {
      // toTelnetClientSendLog("PARSER: Log record cleared successfully (0x02)!");
      return PanelResponseType::ActionSuccess;
    } 
     
    toTelnetClientSendLog("PARSER: Warning - Unhandled status parameter code received.");
    return PanelResponseType::UnknownRejection; 
    
  }

  return PanelResponseType::UnknownResponse; 
}


void fromPanelParseDiscoveryResponse(const byte* buffer, int length) {

  if (length < PanelRxProtocol::DiscoverInitFrame::ProfileTextOffset + PanelRxProtocol::DiscoverInitFrame::ProfileTextLen) {
    return;
  }

  for (int i = 0; i < PanelRxProtocol::DiscoverInitFrame::ProfileTextLen; i++) {
    currentPanelStatus.panelModelCode[i] = (char)buffer[PanelRxProtocol::DiscoverInitFrame::ProfileTextOffset + i];
  }
  currentPanelStatus.panelModelCode[PanelRxProtocol::DiscoverInitFrame::ProfileTextLen] = '\0';
  utilSanitizeJsonText(currentPanelStatus.panelModelCode);
}


void fromPanelParseDiscoverPartitions(const byte* frame, int length, int requestedPartitionNum) {
  
  if (length < PanelRxProtocol::DiscoverPartitionsFrame::ZoneMaskOffset + PanelRxProtocol::DiscoverPartitionsFrame::ZoneMaskBytes) {
    return;
  }

  int targetPartitionNumber = requestedPartitionNum + 1;
  if (targetPartitionNumber > PanelRxProtocol::DiscoverPartitionsFrame::PartitionCount){
    return;
  }

  PartitionStatus& targetPartition = currentPanelStatus.partitions[targetPartitionNumber];
  targetPartition.partitionNumber = targetPartitionNumber;
  targetPartition.allocatedZones[0] = false;

  int zoneNumberCounter = 1;

  for (int byteOffset = 0; byteOffset < PanelRxProtocol::DiscoverPartitionsFrame::ZoneMaskBytes; byteOffset++) {
    int targetByteIndex = PanelRxProtocol::DiscoverPartitionsFrame::ZoneMaskOffset + byteOffset;
    byte currentHardwareByte = frame[targetByteIndex];

    for (int bitPosition = 0; bitPosition < 8; bitPosition++) {
      bool isZoneAssigned = (currentHardwareByte >> bitPosition) & 0x01;
      targetPartition.allocatedZones[zoneNumberCounter] = isZoneAssigned;
      zoneNumberCounter++;
    }
  }
}


void fromPanelParseStayProfiles(const byte* buffer, int length, int pageIndex) {
  
  if (length < PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskOffset + PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskByteLen) {
    return;
  }

  int targetProfileNumber = pageIndex + 1;
  if (targetProfileNumber < 1 || targetProfileNumber > MaxStayProfiles) {
    return;
  }

  StayProfileZones& targetProfile = currentPanelStatus.stayProfiles[targetProfileNumber];
  targetProfile.stayProfileNumber = targetProfileNumber;

  for (int byteIdx = 0; byteIdx < PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskByteLen; byteIdx++) {
    byte maskByte = buffer[PanelRxProtocol::DiscoverStayProfilesFrame::ZoneMaskOffset + byteIdx];

    for (int bitIdx = 0; bitIdx < 8; bitIdx++) {
      int zoneNumber = (byteIdx * 8) + bitIdx + 1; // 1-indexed physical zone
      targetProfile.bypassedZones[zoneNumber] = (maskByte & (1 << bitIdx)) != 0;
    }
  }
}


void fromPanelParseDiscoverZones(const byte* frame, int length) {
  if (length < PanelRxProtocol::DiscoverZonesFrame::NameTextOffset + PanelRxProtocol::DiscoverZonesFrame::NameTextLen){
    return;
  };

  int rawZoneIndex = frame[PanelRxProtocol::DiscoverZonesFrame::ZoneIndexOffset];
  int targetZoneNumber = rawZoneIndex + 1;

  if (targetZoneNumber < 1 || targetZoneNumber > MaxZones) {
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

  for (int i = 0; i < textLength; i++) {
    targetZone.zoneName[i] = (char)frame[nameOffset + i];
  }
  targetZone.zoneName[textLength] = '\0';

  for (int i = textLength - 1; i >= 0; i--) {
    if (targetZone.zoneName[i] == ' ' || targetZone.zoneName[i] == '\0') {
      targetZone.zoneName[i] = '\0';
    } else {
      break;
    }
  }

  utilSanitizeJsonText(targetZone.zoneName);
}


void fromPanelParseDiscoverPanelStatus(const byte* frame, int length) {

  if (length < PanelRxProtocol::DiscoverPanelStatusFrame::SystemTrouble2Offset + 1) {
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

      PartitionStatus& targetPartition = currentPanelStatus.partitions[targetPartitionNumber];

      bool newArmed      = false;
      bool newStayArmed  = false;
      bool newExitDelay  = false;
      bool newEntryDelay = false;

      if (armedNibble == PanelRxProtocol::DiscoverPanelStatusFrame::StateArmedAway) {
        newArmed     = true;
        newStayArmed = false;
      } else if (armedNibble == PanelRxProtocol::DiscoverPanelStatusFrame::StateArmedStay) {
        newArmed     = true;
        newStayArmed = true;
      } else if (armedNibble == PanelRxProtocol::DiscoverPanelStatusFrame::StateExitDelay) {
        newArmed     = true;
        newStayArmed = targetPartition.isStayArmed;
        newExitDelay = true;
      } else if (armedNibble == PanelRxProtocol::DiscoverPanelStatusFrame::StateEntryDelay) {
        newArmed      = true;
        newStayArmed  = targetPartition.isStayArmed;
        newEntryDelay = true;
      }
      bool newAlarming = (alertNibble != 0x00);

      if (targetPartition.isArmed != newArmed ||
          targetPartition.isStayArmed != newStayArmed ||
          targetPartition.isExitDelay != newExitDelay ||
          targetPartition.isEntryDelay != newEntryDelay ||
          targetPartition.isAlarming != newAlarming) {
        mqttQuickStatusDirty = true;
      }

      targetPartition.partitionNumber = targetPartitionNumber;
      targetPartition.isArmed         = newArmed;
      targetPartition.isStayArmed     = newStayArmed;
      targetPartition.isExitDelay     = newExitDelay;
      targetPartition.isEntryDelay    = newEntryDelay;
      targetPartition.isAlarming      = newAlarming;

      if (!newArmed && targetPartition.activeStayProfile != 0) {
        targetPartition.activeStayProfile = 0;
        utilRecalculateStayBypassedZones();
        mqttQuickStatusDirty = true;
      }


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

  if (length < PanelRxProtocol::ZoneStatusFrame::MatrixStartOffset + PanelRxProtocol::ZoneStatusFrame::MatrixTotalBytes) {
    return;
  }

  for (int byteOffset = 0; byteOffset < PanelRxProtocol::ZoneStatusFrame::MatrixTotalBytes; byteOffset++) {
    byte zoneByte = frame[PanelRxProtocol::ZoneStatusFrame::MatrixStartOffset + byteOffset];

    // Each byte holds 2 zones: lower nibble = odd zone (1,3..63), upper nibble = even zone (2,4..64)
    for (int nibbleIdx = 0; nibbleIdx < 2; nibbleIdx++) {
      int targetZoneNumber = (byteOffset * 2) + nibbleIdx + 1; // 1-indexed (1..64)
      int shift = nibbleIdx * 4;
      byte zoneNibble = (zoneByte >> shift) & 0x0F;

      ZoneStatus& targetZone = currentPanelStatus.zones[targetZoneNumber];

      bool newViolated = (zoneNibble & PanelRxProtocol::ZoneStatusFrame::ViolatedMask) != 0;
      bool newTampered = (zoneNibble & PanelRxProtocol::ZoneStatusFrame::TamperedMask) != 0;
      bool newBypassed = ((zoneNibble & PanelRxProtocol::ZoneStatusFrame::BypassedMask) != 0) || targetZone.isStayBypassed;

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

  if (length < PanelRxProtocol::DiscoverLogFrame::EventStateOffset + 1){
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

  namespace EventCode = PanelRxProtocol::DiscoverLogEventCode;
  mqttQuickStatusDirty = true;
  
  switch (outEvent.eventCode) {
    case EventCode::PartitionAwayArmed: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = 0;

      if (partNum >= 1 && partNum <= MaxPartitions) {
        currentPanelStatus.partitions[partNum].activeStayProfile = 0;
        utilRecalculateStayBypassedZones();
      }

      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Away Armed", partNum);
      break;
    }

    case EventCode::DailyAutoTestReport: {
      snprintf(outEvent.summary, sizeof(outEvent.summary),
              "System Auto-Test Report #%u", outEvent.eventState);
      break;
    }


    case EventCode::PartitionStayArmed: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      int profNum = utilDecodeHighNibble1Based(outEvent.eventTarget);
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = profNum;

      if (partNum >= 1 && partNum <= MaxPartitions) {
        if (currentPanelStatus.partitions[partNum].activeStayProfile != profNum) {
          currentPanelStatus.partitions[partNum].activeStayProfile = profNum;
        }
      }

      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Stay Armed (Profile %d)", partNum, profNum);
      utilRecalculateStayBypassedZones();
      break;
    }

    case EventCode::InstallerModeEntered: { // Entered Installer Mode
      snprintf(outEvent.summary, sizeof(outEvent.summary), "Entered Installer Mode");
      break;
    }


    
    case EventCode::PanelPowerUpReset: { // Panel Powered Up / Reset
      snprintf(outEvent.summary, sizeof(outEvent.summary), "Panel Powered Up / Reset");
      break;
    }

    case EventCode::PartitionAwayDisarmed: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = 0;

      if (partNum >= 1 && partNum <= MaxPartitions) {
        currentPanelStatus.partitions[partNum].isArmed           = false;
        currentPanelStatus.partitions[partNum].isStayArmed       = false;
        currentPanelStatus.partitions[partNum].isAlarming        = false;
        currentPanelStatus.partitions[partNum].isEntryDelay      = false;
        currentPanelStatus.partitions[partNum].isExitDelay      = false;
        currentPanelStatus.partitions[partNum].activeStayProfile = 0;
        utilRecalculateStayBypassedZones();
      }
      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Disarmed (Away)", partNum);
      break;
    }


    case EventCode::PartitionEntryDelay: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      int zoneNum = outEvent.eventState + 1;
      outEvent.partitionNumber = partNum;
      outEvent.zoneNumber      = zoneNum;
      char zoneLabel[32];
      utilFormatZoneLabel(zoneNum, zoneLabel, sizeof(zoneLabel));
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Entry Delay Started - %s", partNum, zoneLabel);
      break;
    }


    case EventCode::PartitionAlarmCanceled: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      outEvent.partitionNumber = partNum;
      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Alarm Canceled", partNum);
      break;
    }

    case EventCode::PartitionAlarmTriggered: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      int zoneNum = outEvent.eventState + 1;
      outEvent.partitionNumber = partNum;
      outEvent.zoneNumber      = zoneNum;
      char zoneLabel[32];
      utilFormatZoneLabel(zoneNum, zoneLabel, sizeof(zoneLabel));
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Alarm Triggered - %s", partNum, zoneLabel);
      break;
    }

    case EventCode::PartitionAlarmRestored: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      int zoneNum = outEvent.eventState + 1;
      outEvent.partitionNumber = partNum;
      outEvent.zoneNumber      = zoneNum;
      char zoneLabel[32];
      utilFormatZoneLabel(zoneNum, zoneLabel, sizeof(zoneLabel));
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Alarm Restored - %s", partNum, zoneLabel);
      break;
    }


    case EventCode::ZoneBypassedOnArm: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      int zoneNum = outEvent.eventState + 1;
      outEvent.partitionNumber = partNum;
      outEvent.zoneNumber      = zoneNum;
      char zoneLabel[32];
      utilFormatZoneLabel(zoneNum, zoneLabel, sizeof(zoneLabel));
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Armed with %s Bypassed", partNum, zoneLabel);
      break;
    }

    case EventCode::AcMainsPowerFail: {
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "AC Mains Power Fail");
      break;
    }

    case EventCode::AcMainsPowerRestored: {
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "AC Mains Power Restored");
      break;
    }

    case EventCode::PartitionStayDisarmed: {
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      outEvent.partitionNumber   = partNum;
      outEvent.stayProfileNumber = 0;

      if (partNum >= 1 && partNum <= MaxPartitions) {
        currentPanelStatus.partitions[partNum].isArmed           = false;
        currentPanelStatus.partitions[partNum].isStayArmed       = false;
        currentPanelStatus.partitions[partNum].isAlarming        = false;
        currentPanelStatus.partitions[partNum].isEntryDelay      = false;
        currentPanelStatus.partitions[partNum].isExitDelay       = false;
        currentPanelStatus.partitions[partNum].activeStayProfile = 0;
        utilRecalculateStayBypassedZones();
      }

      snprintf(outEvent.summary, sizeof(outEvent.summary), "Partition %d Disarmed (Stay)", partNum);
      break;
    }

    case EventCode::ZoneBypassed: {
      int zoneNum = outEvent.eventTarget + 1;
      outEvent.zoneNumber = zoneNum;
      char zoneLabel[32];
      utilFormatZoneLabel(zoneNum, zoneLabel, sizeof(zoneLabel));
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "%s Bypassed", zoneLabel);
      break;
    }



    case EventCode::PartitionExitDelay: { 
      int partNum = utilDecodeLowNibble1Based(outEvent.eventTarget);
      outEvent.partitionNumber = partNum;
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "Partition %d Exit Delay Started", partNum);
      break;
    }


    case EventCode::ZoneUnbypassed: { 
      int zoneNum = outEvent.eventTarget + 1;
      outEvent.zoneNumber = zoneNum;
      char zoneLabel[32];
      utilFormatZoneLabel(zoneNum, zoneLabel, sizeof(zoneLabel));
      snprintf(outEvent.summary, sizeof(outEvent.summary),
               "%s Unbypassed", zoneLabel);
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

  if (length < PanelRxProtocol::DiscoverReportsAvailableFrame::UserOrZoneOffset + PanelRxProtocol::DiscoverReportsAvailableFrame::UserOrZoneLen) {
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
  namespace EventCode = PanelRxProtocol::DiscoverReportEventCode;
  switch (outReport.eventCode) {


     case EventCode::AwayArmDisarmOffsetUser: {
      const char* actionLabel = (outReport.eventState == 3) ? "Armed Away" : "Disarmed";
      int userNum = (outReport.userOrZoneNumber > 130) ? (outReport.userOrZoneNumber - 130) : outReport.userOrZoneNumber;
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d %s by User %d", outReport.partitionNumber, actionLabel, userNum);
      break;
    }

    case EventCode::AwayArmDisarmUser: { 
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d %s (Away) by User %d",
               outReport.partitionNumber,
               (outReport.eventState == 3) ? "Armed Away" : "Disarmed",
               outReport.userOrZoneNumber);
      break;
    }


    case EventCode::AlarmCanceledByUser: { 
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Alarm Canceled by User %d",
               outReport.partitionNumber, outReport.userOrZoneNumber);
      break;
    }

    case EventCode::EntryExitBurglaryZoneAlarm: {
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Entry/Exit Burglary %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }

    case EventCode::KeyswitchRemoteArmDisarm: { 
      const char* actionLabel = (outReport.eventState == 3) ? "Armed Away" : "Disarmed";
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d %s via Keyswitch/Remote", outReport.partitionNumber, actionLabel);
      break;
    }

    
    case EventCode::InteriorBurglaryZoneAlarm: { 
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Interior Burglary %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }


    case EventCode::PerimeterBurglaryZoneAlarm: { 
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Perimeter Burglary %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }


    case EventCode::StayArmDisarmOffsetUser: { 
      const char* actionLabel = (outReport.eventState == 3) ? "Stay Armed" : "Stay Disarmed";
      int userNum = (outReport.userOrZoneNumber > 130) ? (outReport.userOrZoneNumber - 130) : outReport.userOrZoneNumber;
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d %s by User %d", outReport.partitionNumber, actionLabel, userNum);
      break;
    }



    case EventCode::BurglaryZoneAlarm: { 
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Burglary %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }

    case EventCode::Tamper: { 
      snprintf(outReport.summary, sizeof(outReport.summary),
               "Partition %d Tamper %s on Zone %d",
               outReport.partitionNumber, stateLabel, outReport.userOrZoneNumber);
      break;
    }



    case EventCode::SystemBatteryLowRestore: {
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
  if (length < PanelRxProtocol::DiscoverDateFrame::DayOffset + 1) {
    return;
  }

  panelClock.year        = incomingBuffer[PanelRxProtocol::DiscoverDateFrame::YearOffset];
  panelClock.month       = incomingBuffer[PanelRxProtocol::DiscoverDateFrame::MonthOffset];
  panelClock.day         = incomingBuffer[PanelRxProtocol::DiscoverDateFrame::DayOffset];
  panelClock.isDateValid = true;
}


void fromPanelParseTimeResponse(const byte* incomingBuffer, int length, PanelDateTime& panelClock) {
  if (length <  PanelRxProtocol::DiscoverTimeFrame::SecondOffset + 1) {
    return;
  }

  panelClock.hour        = incomingBuffer[PanelRxProtocol::DiscoverTimeFrame::HourOffset];
  panelClock.minute      = incomingBuffer[PanelRxProtocol::DiscoverTimeFrame::MinuteOffset];
  panelClock.second      = incomingBuffer[PanelRxProtocol::DiscoverTimeFrame::SecondOffset];
  panelClock.isTimeValid = true;
}


void fromPanelParseActionRejected(PanelRxProtocol::ActionRejectionReason::Reason reason) {
  if (pendingAction.action[0] == '\0') {
    return;
  }

  switch (reason) {
    case PanelRxProtocol::ActionRejectionReason::InvalidPinOrDenied:
      snprintf(pendingAction.error, sizeof(pendingAction.error),
               "Rejected by panel (invalid PIN or command denied)");
      break;

    case PanelRxProtocol::ActionRejectionReason::NotReadyOrAllowed:
    default:
      snprintf(pendingAction.error, sizeof(pendingAction.error),
               "Rejected by panel (not ready or not allowed)");
      break;
  }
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
  utilApplyChecksums(frame);
}

static byte utilFold(unsigned long x) {
  while (x > 0xFF) {
    x = (x & 0xFF) + (x >> 8);
  }
  return (byte)x;
}


void utilCalcChecksums(const byte* frame, int total, byte& val, byte& chk) {
  int v = total - 3;
  unsigned long sum = 0, weighted = 0;
  for (int j = 1; j < v; j++) {
    sum      += frame[j];
    weighted += (unsigned long)frame[j] * (v - j);
  }
  val = utilFold(sum);
  chk = utilFold(weighted);
}


void utilApplyChecksums(byte* frame) {
  int total = utilCalculateFrameSize(frame);
  if (total < PanelTxProtocol::Common::MinFrameLength || total > panelTXBufferSize) {
    return;
  }

  byte val = 0, chk = 0;
  utilCalcChecksums(frame, total, val, chk);

  int v = total - 3;
  frame[v]     = val;
  frame[v + 1] = chk;
  frame[v + 2] = PanelTxProtocol::Common::EOFMarker;
}

int utilCalculateFrameSize(const byte* frame) {
  constexpr int FrameOverheadBytes = 7;
  if (frame == NULL || frame[PanelTxProtocol::Common::SofMarkerOffset] != PanelTxProtocol::Common::SofMarker) {
    return 0;
  }
  byte embeddedLength = frame[PanelTxProtocol::Common::PayloadLengthOffset];
  int totalFrameSize = embeddedLength + FrameOverheadBytes;

  return totalFrameSize;
}




// Read requests share the same header and checksum format as the panel's replies, so if our TX
// is coupled back into RX (e.g. through a logic level converter with no panel attached) the echo
// would be accepted as a genuine reply. Handshake ('H') frames are excluded because the panel may
// legitimately answer with an identical acknowledgement.
bool utilIsEchoOfLastTx(const byte* frame, int total) {
  if (frame == NULL || lastTxFrameLength == 0 || total != lastTxFrameLength) {
    return false;
  }
  if (frame[PanelRxProtocol::Common::MsgTypeOffset] == PanelTxProtocol::ReportAckFrame::MsgType) {
    return false;
  }
  return memcmp(frame, lastTxFrame, total) == 0;
}


bool utilIsIncomingFrameValid(const byte* frame, int total) {
  if (frame == NULL) {
    return false;
  }
  if (total < PanelRxProtocol::Common::MinFrameLength || frame[PanelRxProtocol::Common::SofMarkerOffset] != PanelRxProtocol::Common::SofMarker || frame[total - 1] != PanelRxProtocol::Common::EOFMarker) {
    return false;
  }
  if (utilCalculateFrameSize(frame) != total) {
    return false;
  }


  byte val, chk;
  utilCalcChecksums(frame, total, val, chk);      // same function as the sender
  return frame[total - 3] == val && frame[total - 2] == chk;
}


// ============================================================================
//  9. MQTT CLIENT & COMMAND DISPATCHER
// ============================================================================

bool systemProcessCommand(const char* rawCommand) {
  if (rawCommand == NULL || rawCommand[0] == '\0') {
    return false;
  }

  char scratch[128];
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
    resyncRequested = true;
    return true;
  }

  // "rename <zone> <name>": the name may contain spaces. No name clears it.
  if (strcmp(cmd, "rename") == 0) {
    int zoneNum = (argc >= 2) ? atoi(argv[1]) : 0;
    if (!utilIsZoneConfigured(zoneNum) || renameZoneNumber != 0) {
      return false;
    }
    const char* name = rawCommand + (argv[1] - scratch) + strlen(argv[1]);
    while (*name == ' ' || *name == '\t') {
      name++;
    }
    if (!utilIsZoneNameValid(name)) {
      utilSetRenameError(zoneNum, "Use up to 12 plain letters, numbers and symbols");
      return false;
    }
    strlcpy(renameZoneText, name, sizeof(renameZoneText));
    renameZoneNumber = zoneNum;
    return true;
  }

  if (strcmp(cmd, "rebuild") == 0) {
    mqttHassWipeBeforePublish = true;
    mqttHassDiscoveryDirty    = true;
    mqttHassDiscoveryStep = 0;
    toTelnetClientSendLog("CMD: Rebuilding Home Assistant entities...");
    return true;
  }

  if (strcmp(cmd, "refresh") == 0) {
    mqttDetailStatusDirty = true;
    return true;
  }

  if (strcmp(cmd, "arm") == 0) {
    if (argc < 2) {
      return false;
    }
    int partNum = atoi(argv[1]);
    if (partNum < 1 || partNum > MaxPartitions) {
      return false;
    }
    const char* pinToUse = (argc >= 3) ? argv[2] : armPin;
    toPanelSendArmCommand(partNum, true, false, 1, pinToUse);
    return true;
  }

  if (strcmp(cmd, "stay") == 0) {
    if (argc < 2) {
      return false;
    }
    int partNum = atoi(argv[1]);
    if (partNum < 1 || partNum > MaxPartitions) {
      return false;
    }

    int profileNum = 1;
    const char* pinToUse = armPin;

    if (argc >= 3) {
      int parsedProf = atoi(argv[2]);
      if (parsedProf >= 1 && parsedProf <= MaxStayProfiles && strlen(argv[2]) == 1) {
        profileNum = parsedProf;
        if (argc >= 4) {
          pinToUse = argv[3];
        } 
      } else if (strlen(argv[2]) == 4 || strlen(argv[2]) == 6) {
        pinToUse = argv[2];
      } else {
        return false;
      }
    }

    toPanelSendArmCommand(partNum, true, true, profileNum, pinToUse);
    return true;
  }

  if (strcmp(cmd, "disarm") == 0) {
    if (argc < 2) {
      return false;
    }
    int partNum = atoi(argv[1]);
    if (partNum < 1 || partNum > MaxPartitions) {
      return false;
    }
    const char* pinToUse = (argc >= 3) ? argv[2] : armPin;
    toPanelSendArmCommand(partNum, false, false, 1, pinToUse);
    return true;
  }

  if (strcmp(cmd, "bypass") == 0 || strcmp(cmd, "unbypass") == 0) {
    if (argc < 2) {
      return false;
    }
    int zoneNum = atoi(argv[1]);
    if (zoneNum < 1 || zoneNum > MaxZones) {
      return false;
    }
    const char* pinToUse = (argc >= 3) ? argv[2] : armPin;
    bool setBypass = (strcmp(cmd, "bypass") == 0);
    toPanelSendBypassCommand(zoneNum, setBypass, pinToUse);
    return true;
  }

  if (strcmp(cmd, "mem") == 0) {
    utilTrackHeap(millis());
    CompatMemoryStats m = compatGetMemoryStats();

    snprintf(mqttJsonBuf, sizeof(mqttJsonBuf),
             "{\"chip\":\"%s\",\"heap\":%u,\"max_block\":%u,\"frag\":%u,\"min_heap\":%u,\"min_block\":%u,\"stack_free\":%u,\"stack_used_pct\":%u,\"uptime\":%lu}",
             compatGetChipName(),
             m.freeHeap, m.maxBlock, m.fragPct,
             minFreeHeap, minMaxBlock,
             m.freeStack, m.stackUsedPct,
             millis() / 1000);

    if (mqttClient.connected()) {
      mqttClient.publish("ids/alarm/mem", mqttJsonBuf, false);
    }
    toTelnetClientSendLog(mqttJsonBuf);
    return true;
  }



  if (strcmp(cmd, "pgm") == 0) {
    if (argc < 3) {
      return false;
    }
    int pgmNum = atoi(argv[1]);
    if (pgmNum < 1 || pgmNum > MaxPgms) {
      return false;
    }

    PgmOutputStatus& pgm = currentPanelStatus.pgms[pgmNum];
    if (!pgm.configured) { 
      return false; 
    }
    // Home Assistant switch commands: "pgm <n> trigger_on|trigger_off"
    if (strcmp(argv[2], "trigger_on") == 0) {
      if (pgm.isPulse) {
        toPanelSendPgmOutputCommand(pgmNum, PanelTxProtocol::PgmOutputCommandFrame::ActionPulse, armPin);
        pgm.isOn = false;
      } else {
        toPanelSendPgmOutputCommand(pgmNum, PanelTxProtocol::PgmOutputCommandFrame::ActionOn, armPin);
        pgm.isOn = true;
      }
      mqttQuickStatusDirty = true;
      return true;
    }

    if (strcmp(argv[2], "trigger_off") == 0) {
      if (!pgm.isPulse) {
        toPanelSendPgmOutputCommand(pgmNum, PanelTxProtocol::PgmOutputCommandFrame::ActionOff, armPin);
      }
      pgm.isOn = false;
      mqttQuickStatusDirty = true;
      return true;
    }

    byte actionCode = 0xFF;
    if (strcmp(argv[2], "off") == 0) {
      actionCode = PanelTxProtocol::PgmOutputCommandFrame::ActionOff;
      pgm.isOn = false;
    } else if (strcmp(argv[2], "on") == 0) {
      actionCode = PanelTxProtocol::PgmOutputCommandFrame::ActionOn;
      pgm.isOn = !pgm.isPulse;
    } else if (strcmp(argv[2], "pulse") == 0) {
      actionCode = PanelTxProtocol::PgmOutputCommandFrame::ActionPulse;
      pgm.isOn = false;
    } else {
      return false;
    }

    const char* pinToUse = (argc >= 4) ? argv[3] : armPin;
    toPanelSendPgmOutputCommand(pgmNum, actionCode, pinToUse);
    mqttQuickStatusDirty = true;
    return true;
  }


  return false;



}


void mqttMaintainConnection(unsigned long now) {
  if (WiFi.status() != WL_CONNECTED) {
    mqttReady = false;
    return;
  }

  static unsigned long retryDelayMs = mqttReconnectIntervalMs;

  if (!mqttClient.connected()) {
    mqttReady = false;
    if (now - mqttLastReconnectAttemptMs >= retryDelayMs) {
      panelEngineWaitForBusIdle();
      unsigned long t0 = millis();
      bool ok = mqttClient.connect(otaName, mqtt_user, mqtt_password,
                                  topic_alarm_avail, 0, true, "offline");
      mqttLastReconnectAttemptMs = millis();

      if (ok) {
        mqttClient.publish(topic_alarm_commands, "", true);
        if (!mqttClient.subscribe(topic_alarm_commands)) {
          toTelnetClientSendLog("MQTT: WARNING - Failed to subscribe to command topic, disconnecting...");
          mqttClient.disconnect();
          return;
        }

        retryDelayMs = mqttReconnectIntervalMs;
        toTelnetClientSendLog("MQTT: Connected to broker.");
        mqttClient.publish(topic_alarm_avail, "online", true);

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
  mqttReady = mqttClient.connected();
}


bool mqttPublishHassDiscovery(const char* topic, const char* payload, bool retained = true) {
  if (mqttHassWipeBeforePublish) {
    return mqttClient.publish(topic, "", retained);

  }
    return mqttClient.publish(topic, payload, retained);
}


void mqttOnMessageReceived(char* topic, byte* payload, unsigned int length) {
  if (strcmp(topic, topic_alarm_commands) != 0) {
    return;
  }

  char cmdBuf[128];
  size_t copyLen = (length < sizeof(cmdBuf) - 1) ? length : (sizeof(cmdBuf) - 1);
  memcpy(cmdBuf, payload, copyLen);
  cmdBuf[copyLen] = '\0';

  while (copyLen > 0 && (cmdBuf[copyLen - 1] == '\r' || cmdBuf[copyLen - 1] == '\n' || cmdBuf[copyLen - 1] == ' ')) {
    cmdBuf[--copyLen] = '\0';
  }
  if (copyLen == 0) {
    return;
  }

  char logBuf[160];
  if (systemProcessCommand(cmdBuf)) {
    snprintf(logBuf, sizeof(logBuf), "fromMQTT: Executed '%s'", cmdBuf);
  } else {
    snprintf(logBuf, sizeof(logBuf), "fromMQTT: Invalid command '%s'", cmdBuf);
  }
  toTelnetClientSendLog(logBuf);
}


void mqttBuildQuickStatusJson(char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }

  int pos = 0;
  pos += snprintf(outBuf + pos, bufSize - pos,
                  "{\"model\":\"%s\",\"panel_link\":%s,\"trouble\":{\"ac\":%s,\"battery\":%s,\"siren\":%s,\"tamper\":%s},\"partitions\":[",
                  currentPanelStatus.panelModelCode,
                  currentPanelStatus.panelLinkUp ? "true" : "false",
                  currentPanelStatus.hasAcTrouble ? "true" : "false",
                  currentPanelStatus.hasBatteryTrouble ? "true" : "false",
                  currentPanelStatus.hasSirenTrouble ? "true" : "false",
                  currentPanelStatus.hasTamperTrouble ? "true" : "false");


  bool firstPart = true;
  for (int p = 1; p <= MaxPartitions; p++) {
    const PartitionStatus& part = currentPanelStatus.partitions[p];

    bool hasZones = part.hasZones();
    if (!hasZones && !part.isArmed && !part.isStayArmed && !part.isAlarming) {
      continue;
    }

    const char* stateStr = "disarmed";
    if (part.isAlarming) {
      stateStr = "triggered";
    } else if (part.isEntryDelay) {
      stateStr = "entry_delay";
    } else if (part.isExitDelay) {
      stateStr = "exit_delay";
    } else if (part.isStayArmed) {
      stateStr = "armed_stay";
    } else if (part.isArmed) {
      stateStr = "armed_away";
    }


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
  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, ",");
  }

  pos = utilAppendZoneFlagArray(outBuf, bufSize, pos, "bypassed", 1);
  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, ",");
  }

  pos = utilAppendZoneFlagArray(outBuf, bufSize, pos, "stay_bypassed", 2);
  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, ",");
  }

  pos = utilAppendZoneFlagArray(outBuf, bufSize, pos, "tamper", 3);
  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, "},\"pgms\":[");
  }

  bool firstPgm = true;
  for (int i = 1; i <= MaxPgms; i++) {
    if (!currentPanelStatus.pgms[i].configured) {
      continue;
    }
    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"state\":\"%s\"}",
                      firstPgm ? "" : ",",
                      i,
                      currentPanelStatus.pgms[i].isOn ? "ON" : "OFF");
      firstPgm = false;
    }
  }

  if ((size_t)pos < bufSize) {
    snprintf(outBuf + pos, bufSize - pos, "]}");
  }

}



void mqttBuildDetailsJson(char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }

  int pos = 0;
  pos += snprintf(outBuf + pos, bufSize - pos, "{\"zones\":[");

  bool firstZone = true;
  for (int z = 1; z <= MaxZones; z++) {
    if (!utilIsZoneConfigured(z)) {
      continue;
    }

    char zoneName[PanelRxProtocol::DiscoverZonesFrame::NameTextLen + 1];
    utilGetZoneDisplayName(z, zoneName, sizeof(zoneName));

    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"name\":\"%s\"}",
                      firstZone ? "" : ",",
                      z,
                      zoneName);
      firstZone = false;
    }
  }

  if ((size_t)pos < bufSize) {
    pos += snprintf(outBuf + pos, bufSize - pos, "],\"partitions\":[");
  }

  bool firstPart = true;
  for (int p = 1; p <= MaxPartitions; p++) {
    const PartitionStatus& part = currentPanelStatus.partitions[p];
    bool hasZones = part.hasZones();
    if (!hasZones) {
      continue;
    }

    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"zones\":[",
                      firstPart ? "" : ",",
                      p);
      firstPart = false;

      bool firstAlloc = true;
      for (int z = 1; z <= MaxZones; z++) {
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

  for (int prof = 1; prof <= MaxStayProfiles; prof++) {
    const StayProfileZones& sp = currentPanelStatus.stayProfiles[prof];
    if ((size_t)pos < bufSize) {
      pos += snprintf(outBuf + pos, bufSize - pos,
                      "%s{\"id\":%d,\"bypass_zones\":[",
                      (prof > 1) ? "," : "",
                      prof);

      bool firstByp = true;
      for (int z = 1; z <= MaxZones; z++) {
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
  if (outBuf == NULL || bufSize == 0) {
    return;
  }

  snprintf(outBuf, bufSize,
           "{\"source\":\"alarmlog\",\"timestamp\":\"%04d-%02d-%02d %02d:%02d:%02d\",\"eventcode\":%u,\"partition\":%d,\"stayprofile\":%d,\"zonenumber\":%d,\"msg\":\"%s\"}",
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
  if (outBuf == NULL || bufSize == 0) {
    return;
  }

  snprintf(outBuf, bufSize,
           "{\"source\":\"alarmreport\",\"account\":\"%s\",\"eventstate\":%d,\"eventcode\":%d,\"partition\":%d,\"target\":%d,\"msg\":\"%s\"}",
           rep.account,
           rep.eventState,
           rep.eventCode,
           rep.partitionNumber,
           rep.userOrZoneNumber,
           rep.summary);
}


void mqttBuildActionErrorJson(const PanelPendingAction& act, char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }

  const char* actionLabel = (act.action[0] != '\0') ? act.action : "Panel action";
  snprintf(outBuf, bufSize,
           "{\"source\":\"actionerror\",\"eventcode\":7,\"action\":\"%s\",\"msg\":\"%s: %s\"}",
           actionLabel,
           actionLabel,
           act.error);
}



int utilAppendZoneFlagArray(char* outBuf, size_t bufSize, int pos, const char* keyName, int flagType) {
  if (pos < 0 || (size_t)pos >= bufSize) {
    return pos;
  }
  pos += snprintf(outBuf + pos, bufSize - pos, "\"%s\":[", keyName);

  bool first = true;
  for (int z = 1; z <= MaxZones; z++) {
    const ZoneStatus& zn = currentPanelStatus.zones[z];
    bool match = false;
    if (flagType == 0) {
      match = zn.isViolated;
    } else if (flagType == 1) {
      match = zn.isBypassed;
    } else if (flagType == 2) {
      match = zn.isStayBypassed;
    } else if (flagType == 3) {
      match = zn.isTampered;
    }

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




// ----------------------------------------------------------------------------
//  Home assistant MQTT Builders
// ----------------------------------------------------------------------------

void mqttBuildHassUniqueId(char* outBuf, size_t bufSize, const char* suffix) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }
  snprintf(outBuf, bufSize, "%s_%s", hass_node_id, suffix);
}


void mqttBuildHassDiscoveryTopic(char* outBuf, size_t bufSize, const char* component, const char* objectId) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }
  snprintf(outBuf, bufSize, "homeassistant/%s/%s/%s/config", component, hass_node_id, objectId);
}


void mqttBuildHassDeviceJson(char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }
  snprintf(outBuf, bufSize,
           "\"dev\":{\"ids\":[\"%s\"],\"name\":\"%s\",\"mf\":\"IDS\",\"mdl\":\"%s\"}",
           hass_node_id,
           hass_friendly_name,
           currentPanelStatus.panelModelCode[0] != '\0' ? currentPanelStatus.panelModelCode : "IDS");
}



void mqttBuildHassPartitionConfig(int partNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[16];
  char devJson[192];
  char availJson[256]; 

  snprintf(objId, sizeof(objId), "p%d", partNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson)); 

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\","
           "\"val_tpl\":\"{%% set s = (value_json.partitions | selectattr('id', 'equalto', %d) | list | first | default({'state':'disarmed'})).state %%}"
           "{{ 'armed_home' if s == 'armed_stay' else ('arming' if s == 'exit_delay' else ('pending' if s == 'entry_delay' else s)) }}\","
           "\"cmd_t\":\"%s\",\"pl_disarm\":\"disarm %d\",\"pl_arm_away\":\"arm %d\",\"pl_arm_home\":\"stay %d 1\","
           "\"sup_feat\":[\"arm_home\",\"arm_away\"],"
           "\"code_arm_req\":false,\"code_disarm_req\":false,"
           "%s,%s}",
           partNum, uniqId,
           topic_alarm_status, partNum,
           topic_alarm_commands, partNum, partNum, partNum,
           availJson, devJson);
}


void mqttBuildHassStayButtonConfig(int partNum, int profileNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[192];
  char availJson[256];

  snprintf(objId, sizeof(objId), "p%d_stay%d", partNum, profileNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d Stay Profile %d\",\"uniq_id\":\"%s\","
           "\"cmd_t\":\"%s\",\"pl_prs\":\"stay %d %d\","
           "\"icon\":\"mdi:shield-home\",%s,%s}",
           partNum, profileNum, uniqId,
           topic_alarm_commands, partNum, profileNum,
           availJson, devJson);
}


void mqttBuildHassZoneSensorConfig(int zoneNum, const char* zoneName, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[16];
  char devJson[192];
  char availJson[256];

  snprintf(objId, sizeof(objId), "z%d", zoneNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"%s\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ 'ON' if %d in value_json.zones.violated else 'OFF' }}\","
           "%s,%s}",
           zoneName, uniqId,
           topic_alarm_status, zoneNum,
           availJson, devJson);
}


void mqttBuildHassZoneBypassConfig(int zoneNum, const char* zoneName, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[192];
  char availJson[256];

  snprintf(objId, sizeof(objId), "z%d_byp", zoneNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"%s Bypass\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ 'ON' if %d in value_json.zones.bypassed else 'OFF' }}\","
           "\"stat_on\":\"ON\",\"stat_off\":\"OFF\","
           "\"cmd_t\":\"%s\",\"pl_on\":\"bypass %d\",\"pl_off\":\"unbypass %d\","
           "\"icon\":\"mdi:shield-off-outline\",%s,%s}",
           zoneName, uniqId,
           topic_alarm_status, zoneNum,
           topic_alarm_commands, zoneNum, zoneNum,
           availJson, devJson);
}


void mqttBuildHassZoneNameConfig(int zoneNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[192];
  char availJson[256];

  snprintf(objId, sizeof(objId), "z%d_name", zoneNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Zone %d Name\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ value_json.zones | selectattr('id','eq',%d) | map(attribute='name') | first | default('') }}\","
           "\"cmd_t\":\"%s\",\"cmd_tpl\":\"rename %d {{ value }}\","
           "\"min\":0,\"max\":%d,\"ent_cat\":\"config\",\"icon\":\"mdi:rename-box\",%s,%s}",
           zoneNum, uniqId,
           topic_alarm_details, zoneNum,
           topic_alarm_commands, zoneNum,
           PanelTxProtocol::ZoneNameWriteFrame::NameTextLen,
           availJson, devJson);
}


void mqttBuildHassPartitionStatusConfig(int partNum, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[192];
  char availJson[256];

  snprintf(objId, sizeof(objId), "p%d_status", partNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d Status\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\","
           "\"val_tpl\":\"{%% set p = (value_json.partitions | selectattr('id', 'equalto', %d) | list | first | default({'state':'disarmed','profile':0})) %%}"
           "{{ 'armed_stay_' ~ p.profile if (p.state == 'armed_stay' and p.profile > 0) else p.state }}\","
           "\"icon\":\"mdi:shield-check-outline\",%s,%s}",
           partNum, uniqId,
           topic_alarm_status, partNum,
           availJson, devJson);
}


void mqttBuildHassLastEventConfig(char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[192];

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
  char devJson[192];
  char availJson[256];

  snprintf(objId, sizeof(objId), "p%d_arm_away", partNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Partition %d Arm Away\",\"uniq_id\":\"%s\","
           "\"cmd_t\":\"%s\",\"pl_prs\":\"arm %d\","
           "\"icon\":\"mdi:shield-lock\",%s,%s}",
           partNum, uniqId,
           topic_alarm_commands, partNum,
           availJson, devJson);
}


void mqttBuildHassTroubleSensorConfig(const char* name, const char* objId, const char* jsonKey, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[192];
  char availJson[256];

  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"%s\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ 'ON' if value_json.trouble.%s else 'OFF' }}\","
           "\"dev_cla\":\"problem\",\"ent_cat\":\"diagnostic\","
           "%s,%s}",
           name, uniqId,
           topic_alarm_status, jsonKey,
           availJson, devJson);
}


void mqttBuildHassRecreateEntitiesConfig(char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[192];

  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), "recreate_entities");
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Resync Entity Names\",\"uniq_id\":\"%s\","
           "\"cmd_t\":\"%s\",\"pl_prs\":\"resync\","
           "\"icon\":\"mdi:auto-fix\",\"ent_cat\":\"config\","
           "\"avty_t\":\"%s\",%s}",
           uniqId,
           topic_alarm_commands,
           topic_alarm_avail, devJson);
}


void mqttBuildHassRebuildEntitiesConfig(char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[192];

  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), "rebuild_entities");
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Rebuild Entities (Debug)\",\"uniq_id\":\"%s\","
           "\"cmd_t\":\"%s\",\"pl_prs\":\"rebuild\","
           "\"ent_cat\":\"diagnostic\",\"icon\":\"mdi:refresh-auto\","
           "\"avty_t\":\"%s\",%s}",
           uniqId,
           topic_alarm_commands,
           topic_alarm_avail, devJson);
}



void mqttBuildHassPgmSwitchConfig(int pgmNum, const char* pgmName, char* outBuf, size_t bufSize) {
  char uniqId[64];
  char objId[24];
  char devJson[192];
  char availJson[256];

  snprintf(objId, sizeof(objId), "pgm%d", pgmNum);
  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), objId);
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));
  mqttBuildHassPanelAvailabilityJson(availJson, sizeof(availJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"%s\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\","
           "\"val_tpl\":\"{%% set p = (value_json.pgms | selectattr('id', 'equalto', %d) | list | first | default({'state':'OFF'})) %%}{{ p.state }}\","
           "\"stat_on\":\"ON\",\"stat_off\":\"OFF\","
           "\"cmd_t\":\"%s\",\"pl_on\":\"pgm %d trigger_on\",\"pl_off\":\"pgm %d trigger_off\","
           "\"icon\":\"mdi:electric-switch\",%s,%s}",
           pgmName, uniqId,
           topic_alarm_status, pgmNum,
           topic_alarm_commands, pgmNum, pgmNum,
           availJson, devJson);
}


void mqttBuildHassPanelLinkSensorConfig(char* outBuf, size_t bufSize) {
  char uniqId[64];
  char devJson[192];

  mqttBuildHassUniqueId(uniqId, sizeof(uniqId), "panel_link");
  mqttBuildHassDeviceJson(devJson, sizeof(devJson));

  snprintf(outBuf, bufSize,
           "{\"name\":\"Panel Link\",\"uniq_id\":\"%s\","
           "\"stat_t\":\"%s\",\"val_tpl\":\"{{ 'ON' if value_json.panel_link else 'OFF' }}\","
           "\"dev_cla\":\"connectivity\",\"ent_cat\":\"diagnostic\","
           "\"avty_t\":\"%s\",%s}",
           uniqId,
           topic_alarm_status,
           topic_alarm_avail, devJson);
}


void mqttBuildHassPanelAvailabilityJson(char* outBuf, size_t bufSize) {
  snprintf(outBuf, bufSize,
           "\"avty\":[{\"t\":\"%s\"},{\"t\":\"%s\",\"val_tpl\":\"{{ 'online' if value_json.panel_link else 'offline' }}\"}],\"avty_mode\":\"all\"",
           topic_alarm_avail, topic_alarm_status);
}


void mqttProcessHassDiscovery() {
  if (!mqttHassDiscoveryDirty || !mqttClient.connected()) {
    return;
  }


  char topicBuf[128];
  char objId[24];

  // Steps 0..7: Partitions 1..8 (+ Stay Profile 1..4 buttons for active partitions)
  if (mqttHassDiscoveryStep < 8) {
    int p = mqttHassDiscoveryStep + 1;
    const PartitionStatus& part = currentPanelStatus.partitions[p];

    bool hasZones = part.hasZones();

    snprintf(objId, sizeof(objId), "p%d", p);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "alarm_control_panel", objId);

    if (hasZones) {
      mqttBuildHassPartitionConfig(p, mqttJsonBuf, sizeof(mqttJsonBuf));
      mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

      snprintf(objId, sizeof(objId), "p%d_arm_away", p);
      mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "button", objId);
      mqttBuildHassArmAwayButtonConfig(p, mqttJsonBuf, sizeof(mqttJsonBuf));
      mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

      for (int prof = 1; prof <= MaxStayProfiles; prof++) {
        snprintf(objId, sizeof(objId), "p%d_stay%d", p, prof);
        mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "button", objId);
        mqttBuildHassStayButtonConfig(p, prof, mqttJsonBuf, sizeof(mqttJsonBuf));
        mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);
      }
    } else {
      mqttPublishHassDiscovery(topicBuf, "", true);
    }


    snprintf(objId, sizeof(objId), "p%d_status", p);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "sensor", objId);
    if (hasZones) {
      mqttBuildHassPartitionStatusConfig(p, mqttJsonBuf, sizeof(mqttJsonBuf));
      mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);
    } else {
      mqttPublishHassDiscovery(topicBuf, "", true);
    }

    mqttHassDiscoveryStep++;
    return;
  }

  // Steps 8..71: Zones 1..64 (Violated binary_sensor + Bypass switch, or empty "" to clear unused)
  if (mqttHassDiscoveryStep < 72) {
    int z = (mqttHassDiscoveryStep - 8) + 1;
    bool isConfigured = utilIsZoneConfigured(z);
    char zoneName[PanelRxProtocol::DiscoverZonesFrame::NameTextLen + 1];
    utilGetZoneDisplayName(z, zoneName, sizeof(zoneName));

    snprintf(objId, sizeof(objId), "z%d", z);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", objId);
    if (isConfigured) {
      mqttBuildHassZoneSensorConfig(z, zoneName, mqttJsonBuf, sizeof(mqttJsonBuf));
      mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);
    } else {
      mqttPublishHassDiscovery(topicBuf, "", true);
    }

    snprintf(objId, sizeof(objId), "z%d_byp", z);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "switch", objId);
    if (isConfigured) {
      mqttBuildHassZoneBypassConfig(z, zoneName, mqttJsonBuf, sizeof(mqttJsonBuf));
      mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);
    } else {
      mqttPublishHassDiscovery(topicBuf, "", true);
    }

    snprintf(objId, sizeof(objId), "z%d_name", z);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "text", objId);
    if (isConfigured) {
      mqttBuildHassZoneNameConfig(z, mqttJsonBuf, sizeof(mqttJsonBuf));
      mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);
    } else {
      mqttPublishHassDiscovery(topicBuf, "", true);
    }

    mqttHassDiscoveryStep++;
    return;
  }

  // Step 72: Global Push Info / Last Event sensor (DL & DR)
  if (mqttHassDiscoveryStep == 72) {
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "sensor", "last_event");
    mqttBuildHassLastEventConfig(mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttHassDiscoveryStep++;
    return;
  }


  // Step 73: System Trouble binary_sensors (AC, Battery, Siren, Tamper)
  if (mqttHassDiscoveryStep == 73) {
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_ac");
    mqttBuildHassTroubleSensorConfig("AC Trouble", "tr_ac", "ac", mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_battery");
    mqttBuildHassTroubleSensorConfig("Battery Trouble", "tr_battery", "battery", mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_siren");
    mqttBuildHassTroubleSensorConfig("Siren Trouble", "tr_siren", "siren", mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "tr_tamper");
    mqttBuildHassTroubleSensorConfig("Tamper Trouble", "tr_tamper", "tamper", mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "binary_sensor", "panel_link");
    mqttBuildHassPanelLinkSensorConfig(mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttHassDiscoveryStep++;
    return;
  }


  // Step 74: Configuration utility buttons (Resync Entities & Rebuild Entities (Debug))
  if (mqttHassDiscoveryStep == 74) {
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "button", "recreate_entities");
    mqttBuildHassRecreateEntitiesConfig(mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "button", "rebuild_entities");
    mqttBuildHassRebuildEntitiesConfig(mqttJsonBuf, sizeof(mqttJsonBuf));
    mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);

    mqttHassDiscoveryStep++;
    return;
  }


  // Steps 75..90: PGM Outputs 1..16 (Switch for configured PGMs)
  if (mqttHassDiscoveryStep < 91) {
    int pgmNum = (mqttHassDiscoveryStep - 75) + 1;
    const PgmOutputStatus& pgm = currentPanelStatus.pgms[pgmNum];

    snprintf(objId, sizeof(objId), "pgm%d", pgmNum);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "switch", objId);
    if (pgm.configured) {
      mqttBuildHassPgmSwitchConfig(pgmNum, pgm.name, mqttJsonBuf, sizeof(mqttJsonBuf));
      mqttPublishHassDiscovery(topicBuf, mqttJsonBuf, true);
    } else {
      mqttPublishHassDiscovery(topicBuf, "", true);
    }

    // Clear legacy pgm<n>_mode select entities from Home Assistant
    snprintf(objId, sizeof(objId), "pgm%d_mode", pgmNum);
    mqttBuildHassDiscoveryTopic(topicBuf, sizeof(topicBuf), "select", objId);
    mqttPublishHassDiscovery(topicBuf, "", true);

    mqttHassDiscoveryStep++;
    return;
  }





  mqttHassDiscoveryDirty = false;
  mqttHassDiscoveryStep  = 0;
  if (mqttHassWipeBeforePublish){
    mqttHassWipeBeforePublish = false;
    resyncRequested = true;
  }
  toTelnetClientSendLog("MQTT: Home Assistant discovery configs published.");
}







// ============================================================================
//  10. GENERAL & TIME UTILITIES
// ============================================================================

void utilScramblePin(byte* targetBuffer, int startOffset, const char* rawPin) {
  if (targetBuffer == NULL || rawPin == NULL) {
    return;
  }

  char paddedPin[6] = {'0', '0', '0', '0', '0', '0'};
  int rawLen = strlen(rawPin);
  
  for (int i = 0; i < 6; i++) {
    if (i < rawLen) {
      paddedPin[i] = rawPin[i];
    }
  }

  targetBuffer[startOffset + 0] = paddedPin[4]; // Output 0 <- Input 4
  targetBuffer[startOffset + 1] = paddedPin[2]; // Output 1 <- Input 2
  targetBuffer[startOffset + 2] = paddedPin[1]; // Output 2 <- Input 1
  targetBuffer[startOffset + 3] = paddedPin[5]; // Output 3 <- Input 5
  targetBuffer[startOffset + 4] = paddedPin[3]; // Output 4 <- Input 3
  targetBuffer[startOffset + 5] = paddedPin[0]; // Output 5 <- Input 0
}


void utilBuildHardwareKey(byte* targetBuffer, int startOffset, const char* serialCode) {
  if (targetBuffer == NULL || serialCode == NULL) {
    return;
  }

  byte d[6] = {0, 0, 0, 0, 0, 0};
  int len = strlen(serialCode);

  for (int i = 0; i < 6; i++) {
    if (i < len && serialCode[i] >= '0' && serialCode[i] <= '9') {
      d[i] = serialCode[i] - '0';
    }
  }

  targetBuffer[startOffset + 0] = d[4]; // Output 0 <- Input 4
  targetBuffer[startOffset + 1] = d[2]; // Output 1 <- Input 2
  targetBuffer[startOffset + 2] = d[5]; // Output 2 <- Input 5
  targetBuffer[startOffset + 3] = d[1]; // Output 3 <- Input 1
  targetBuffer[startOffset + 4] = d[3]; // Output 4 <- Input 3
  targetBuffer[startOffset + 5] = d[0]; // Output 5 <- Input 0
}


int utilDecodeContactIdDigits(const byte* buffer, int offset, int count) {
  int value = 0;
  for (int i = 0; i < count; i++) {
    int digit = buffer[offset + i] % 10;
    value = (value * 10) + digit;
  }
  return value;
}


void utilRecalculateStayBypassedZones() {

  for (int z = 1; z <= MaxZones; z++) {
    bool stayBypassed = false;

    for (int p = 1; p <= MaxPartitions; p++) {
      byte profNum = currentPanelStatus.partitions[p].activeStayProfile;
      if (profNum >= 1 && profNum <= MaxStayProfiles &&
          currentPanelStatus.partitions[p].allocatedZones[z] &&
          currentPanelStatus.stayProfiles[profNum].bypassedZones[z]) {
        stayBypassed = true;
        break;
      }
    }

    if (currentPanelStatus.zones[z].isStayBypassed != stayBypassed) {
      mqttQuickStatusDirty = true;
      if (stayBypassed) {
        currentPanelStatus.zones[z].isBypassed = true;
      } else {
        currentPanelStatus.zones[z].isBypassed = false;
      }
    }

    currentPanelStatus.zones[z].isStayBypassed = stayBypassed;
  }

}


void utilSetPendingAction(int partitionNum, bool setArm, bool stayArm, int stayProfileNum) {
  memset(&pendingAction, 0, sizeof(PanelPendingAction));

  if (!setArm) {
    snprintf(pendingAction.action, sizeof(pendingAction.action),
             "Disarm Partition %d", partitionNum);
  } else if (stayArm) {
    snprintf(pendingAction.action, sizeof(pendingAction.action),
             "Stay Arm Partition %d (Profile %d)", partitionNum, stayProfileNum);
  } else {
    snprintf(pendingAction.action, sizeof(pendingAction.action),
             "Away Arm Partition %d", partitionNum);
  }
}


void utilClearPendingAction() {
  memset(&pendingAction, 0, sizeof(pendingAction));
}


void utilSetPendingAction(int zoneNum, bool setBypass) {
  memset(&pendingAction, 0, sizeof(PanelPendingAction));

  char zoneLabel[32];
  utilFormatZoneLabel(zoneNum, zoneLabel, sizeof(zoneLabel));

  snprintf(pendingAction.action, sizeof(pendingAction.action),
           "%s %s", setBypass ? "Bypass" : "Unbypass", zoneLabel);
}


void utilSetPendingAction(int pgmNum, byte actionCode) {
  memset(&pendingAction, 0, sizeof(PanelPendingAction));

  const char* actionLabel = "Pulse";
  if (actionCode == PanelTxProtocol::PgmOutputCommandFrame::ActionOn) {
    actionLabel = "Turn On";
  } else if (actionCode == PanelTxProtocol::PgmOutputCommandFrame::ActionOff) {
    actionLabel = "Turn Off";
  }

  snprintf(pendingAction.action, sizeof(pendingAction.action),
           "%s PGM %d", actionLabel, pgmNum);
}


void utilSetRenameError(int zoneNum, const char* error) {
  snprintf(pendingAction.action, sizeof(pendingAction.action), "Rename Zone %d", zoneNum);
  strlcpy(pendingAction.error, error, sizeof(pendingAction.error));
}


// Plain ASCII only. Quotes and backslashes are left out because names are published as JSON.
bool utilIsZoneNameValid(const char* name) {
  if (name == NULL || strlen(name) > (size_t)PanelTxProtocol::ZoneNameWriteFrame::NameTextLen) {
    return false;
  }
  for (const char* c = name; *c != '\0'; c++) {
    if (*c < 0x20 || *c > 0x7E || *c == '"' || *c == '\\') {
      return false;
    }
  }
  return true;
}


bool utilIsZoneNamed(int zoneNum) {
  if (zoneNum < 1 || zoneNum > MaxZones) {
    return false;
  }
  const char* name = currentPanelStatus.zones[zoneNum].zoneName;
  return name[0] != '\0' && (uint8_t)name[0] != 0xFF;
}


// A zone is in use if it has a name on the panel or is allocated to any partition.
// Panels set up through the HYYP app can have working zones with no name in panel memory.
bool utilIsZoneConfigured(int zoneNum) {
  if (zoneNum < 1 || zoneNum > MaxZones) {
    return false;
  }
  if (utilIsZoneNamed(zoneNum)) {
    return true;
  }
  for (int p = 1; p <= MaxPartitions; p++) {
    if (currentPanelStatus.partitions[p].allocatedZones[zoneNum]) {
      return true;
    }
  }
  return false;
}


// Panel zone name, or "Zone <n>" when the panel has no name stored.
void utilGetZoneDisplayName(int zoneNum, char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }
  if (utilIsZoneNamed(zoneNum)) {
    strlcpy(outBuf, currentPanelStatus.zones[zoneNum].zoneName, bufSize);
  } else {
    snprintf(outBuf, bufSize, "Zone %d", zoneNum);
  }
}


void utilFormatZoneLabel(int zoneNum, char* outBuf, size_t bufSize) {
  if (outBuf == NULL || bufSize == 0) {
    return;
  }

  const char* zoneName = (zoneNum >= 1 && zoneNum <= MaxZones) ? currentPanelStatus.zones[zoneNum].zoneName : "";
  if (zoneName[0] != '\0' && (uint8_t)zoneName[0] != 0xFF) {
    snprintf(outBuf, bufSize, "%s (Zone %d)", zoneName, zoneNum);
  } else {
    snprintf(outBuf, bufSize, "Zone %d", zoneNum);
  }
}


void utilSynchroniseEspClock() {
  if (!espClockHasFirstSync && time(nullptr) > 1700000000) {
    espClockHasFirstSync = true;
  }
}



long utilCalculatePanelClockDriftSeconds(PanelDateTime panelTime) {
  if (!panelTime.isDateValid || !panelTime.isTimeValid) {
    return -1;
  }

  time_t nowSeconds;
  time(&nowSeconds);
  struct tm *timeStructure = localtime(&nowSeconds);
  if (timeStructure == NULL){
    return -1;
  }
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
  if (frame == NULL || frameSize <= 0 || telnetQuietMode || !telnetActive()) {
    return;
  }

  char line[160];
  int n = snprintf(line, sizeof(line), "%s", direction);
  for (int i = 0; i < frameSize && n < (int)sizeof(line) - 4; i++) {
    n += snprintf(line + n, sizeof(line) - n, "%02X ", frame[i]);
  }
  toTelnetClientSendLog(line);
}

void utilSanitizeJsonText(char* text) {
  if (text == NULL) {
    return;
  }
  for (size_t i = 0; text[i] != '\0'; i++) {
    unsigned char c = (unsigned char)text[i];
    if (c == '"' || c == '\\' || c < 0x20 || c == 0x7F || c >= 0x80) {
      text[i] = '_';
    }
  }
}

static inline int utilDecodeLowNibble1Based(byte value) {
  return (value & 0x0F) + 1;
}

static inline int utilDecodeHighNibble1Based(byte value) {
  return ((value >> 4) & 0x0F) + 1;
}




// ============================================================================
//  11. TELNET SERVER & DIAGNOSTIC CLI
// ============================================================================

#ifdef DEBUG_MODE


constexpr uint16_t telnetPort = 23;
WiFiServer telnetServer(telnetPort);
WiFiClient telnetClient;


void initTelnetServer() {
  telnetQuietMode = false;
  telnetServer.begin();
  telnetServer.setNoDelay(true); 
}



void utilMaintainTelnetServer() {

  if (!telnetServer.hasClient()) {
    return;
  }


  if (telnetClient && !telnetClient.connected()) {
    telnetClient.stop();
  }
  

  telnetClient = compatAcceptTelnetClient(telnetServer);
  telnetClient.flush();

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

  if (systemProcessCommand(rawLine)) {
    char logBuf[128];
    snprintf(logBuf, sizeof(logBuf), "fromTELNET: Executed '%s'", rawLine);
    toTelnetClientSendLog(logBuf);
    return;
  }

  if (strncmp(rawLine, "raw ", 4) == 0) {
    const char* hexPayload = rawLine + 4;
    while (*hexPayload == ' ') {
      hexPayload++;
    }
    if (*hexPayload == '\0') {
      toTelnetClientSendLog("Error: Usage 'raw <hex bytes...>'");
      return;
    }
    toTelnetClientSendLog("fromTELNET: Queueing raw frame...");
    toPanelSendRawFrame(hexPayload);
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
  if (!telnetActive()) {
    return;
  }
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
  for (int p = 1; p <= MaxPartitions; p++) {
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
    for (int z = 1; z <= MaxZones; z++) {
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
    for (int z = 1; z <= MaxZones; z++) {
      toTelnetPrintSingleZone(z);
    }
    return;
  }

  if (strcmp(filterArg, "active") == 0) {
    toTelnetClientSendLog("=== ACTIVE ZONES (Violated / Tampered / Bypassed / Stay Bypassed) ===");
    int shown = 0;
    for (int z = 1; z <= MaxZones; z++) {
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
  if (targetZone >= 1 && targetZone <= MaxZones) {
    toTelnetPrintSingleZone(targetZone);
  } else {
    toTelnetClientSendLog("Error: Usage 'zones [all | active | <1..64>]'");
  }
}


void toTelnetPrintSingleZone(int zoneNum) {
  const ZoneStatus& z = currentPanelStatus.zones[zoneNum];

  char partList[24] = "";
  int pos = 0;
  for (int p = 1; p <= MaxPartitions; p++) {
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
  char line[240];
  for (int p = 1; p <= MaxPartitions; p++) {
    const PartitionStatus& part = currentPanelStatus.partitions[p];
    char zonesStr[240] = "";
    int pos = 0;
    for (int z = 1; z <= MaxZones; z++) {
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
  char line[240];
  for (int prof = 1; prof <= MaxStayProfiles; prof++) {
    const StayProfileZones& sp = currentPanelStatus.stayProfiles[prof];
    char zonesStr[240] = "";
    int pos = 0;
    for (int z = 1; z <= MaxZones; z++) {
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
  utilTrackHeap(millis());
  CompatMemoryStats m = compatGetMemoryStats();

  char line[128];
  snprintf(line, sizeof(line), "--- %s MEMORY & STACK ---", compatGetChipName());
  toTelnetClientSendLog(line);

  snprintf(line, sizeof(line), "Heap:  %u B free (~%u%% used) | Max Block: %u B | Frag: %u%%",
           m.freeHeap, m.heapUsedPct, m.maxBlock, m.fragPct);
  toTelnetClientSendLog(line);

  snprintf(line, sizeof(line), "Min:   %u B free | Min Max Block: %u B",
           minFreeHeap, minMaxBlock);
  toTelnetClientSendLog(line);

  snprintf(line, sizeof(line), "Stack: %u B free / %u B (%u%% used)",
           m.freeStack, m.totalStack, m.stackUsedPct);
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
  if (t == NULL) {
    return;
  }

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

void toPanelSendRawFrame(const char* hex) {
  byte buf[panelTXBufferSize];
  int n = 0;
  while (*hex && n < panelTXBufferSize) {
    char* end;
    long v = strtol(hex, &end, 16);
    if (end == hex) {
      break;
    }                          // not a number: stop
    buf[n++] = (byte)v;
    hex = end;
  }
  if (n > 0) {
    toPanelSendData(buf, n);
  }
}


#else


  inline void initTelnetServer() {}
  inline void utilMaintainTelnetServer() {}
  inline void fromTelnetProcessCommands() {}
  inline void toTelnetClientSendLog(const char* msg) { (void)msg; }
  inline bool telnetActive() { return false; }


#endif


void utilTrackHeap(unsigned long now) {
  static unsigned long lastHeapCheckMs = 0;
  if (now - lastHeapCheckMs < 1000) {
    return;
  }
  lastHeapCheckMs = now;

  CompatMemoryStats m = compatGetMemoryStats();
  if (m.freeHeap < minFreeHeap) {
    minFreeHeap = m.freeHeap;
    char buf[96];
    snprintf(buf, sizeof(buf), "MEM: New min heap = %u B (max block = %u B, frag = %u%%)",
             m.freeHeap, m.maxBlock, m.fragPct);
    toTelnetClientSendLog(buf);
  }
  if (m.maxBlock < minMaxBlock) {
    minMaxBlock = m.maxBlock;
  }
}