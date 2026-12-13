# IDS Alarm Panel — MQTT Interface Guide

## 1. MQTT Topics Overview

| Topic | Direction | Retained | Update Frequency | Description |
| :--- | :--- | :--- | :--- | :--- |
| `ids/alarm/availability` | ESP -> Broker | Yes | On connect / LWT | `"online"` when connected, `"offline"` via Last Will on disconnect. |
| `ids/alarm/alarm_status` | ESP -> Broker | Yes | Immediate on change + every 30s | Compact live state (troubles, partition arm/alarm states, abnormal zones). |
| `ids/alarm/alarm_details` | ESP -> Broker | Yes | After boot/resync or `refresh` command | Structural metadata (configured zone names, partition zone allocations, stay profiles). |
| `ids/alarm/alarm_event` | ESP -> Broker | No | Immediate as events occur | Real-time chronological events from the panel log (`DL`) and Contact ID reports (`DR`). |
| `ids/alarm/alarm_commands` | Broker -> ESP | No | On demand | Plain-text command input for arming, disarming, bypassing, and syncing. |

---

## 2. Supported Commands (`ids/alarm/alarm_commands`)

Send plain-text payloads (no JSON wrapper required) to `ids/alarm/alarm_commands`. If `[pin]` is omitted, the default `armPin` configured in `secrets.h` is used.

| Command Syntax | Arguments | Example | Description |
| :--- | :--- | :--- | :--- |
| `arm <partition> [pin]` | `partition`: `1..8`<br>`pin`: optional user code | `arm 1`<br>`arm 1 1234` | Away-arms the target partition. |
| `stay <partition> [profile] [pin]` | `partition`: `1..8`<br>`profile`: `1..4` (default `1`)<br>`pin`: optional user code | `stay 1`<br>`stay 1 2`<br>`stay 1 2 1234` | Stay-arms the target partition using the specified stay profile. |
| `disarm <partition> [pin]` | `partition`: `1..8`<br>`pin`: optional user code | `disarm 1`<br>`disarm 1 1234` | Disarms the target partition and cancels any active alarm. |
| `bypass <zone> [pin]` | `zone`: `1..64`<br>`pin`: optional user code | `bypass 4`<br>`bypass 4 1234` | Manually bypasses the specified zone. |
| `unbypass <zone> [pin]` | `zone`: `1..64`<br>`pin`: optional user code | `unbypass 4`<br>`unbypass 4 1234` | Removes manual bypass from the specified zone. |
| `refresh`  | None | `refresh` | Forces an immediate republish of `ids/alarm/alarm_details`. |
| `resync` | None | `resync` | Triggers a full panel discovery resync (re-reads zones, partitions, profiles, and clock). |

---

## 3. Outbound JSON Payload Layouts

### A. Quick Status (`ids/alarm/alarm_status`)
Published immediately whenever a partition state, system trouble, or zone status changes, plus every 30 seconds as a keep-alive.
* **`partitions[].state`**: `"disarmed"`, `"armed_away"`, `"armed_stay"`, or `"triggered"`.
* **`zones`**: Each array contains the **1-indexed zone numbers (`1..64`)** currently active in that condition (empty `[]` if none):
  * `violated`: Zones currently open or triggered.
  * `bypassed`: Zones manually bypassed by a user.
  * `stay_bypassed`: Zones automatically bypassed by the active stay profile.
  * `tamper`: Zones reporting a tamper fault.

```json
{
  "model": "30002800",
  "trouble": {
    "ac": false,
    "battery": false,
    "siren": false,
    "tamper": false
  },
  "partitions": [
    {
      "id": 1,
      "state": "armed_stay",
      "profile": 2
    }
  ],
  "zones": {
    "violated" [1,3],
    "bypassed": [2],
    "stay_bypassed": [],
    "tamper": []
  }
}
```


### B. Panel Details (`ids/alarm/alarm_details`)
Published after boot discovery / `resync` or when `refresh` is sent. Unprogrammed zones are omitted.

```json
{
  "zones": [
    { "id": 1, "name": "Front Door" },
    { "id": 4, "name": "Study PIR" }
  ],
  "partitions": [
    { "id": 1, "zones": [1, 2, 3, 4] }
  ],
  "stay_profiles": [
    { "id": 1, "bypass_zones": [3, 4] },
    { "id": 2, "bypass_zones": [4] },
    { "id": 3, "bypass_zones": [] },
    { "id": 4, "bypass_zones": [] }
  ]
}
```

### C. Event Stream (`ids/alarm/alarm_event`)
Two event formats are published to `ids/alarm/alarm_event` depending on whether the record originated from the panel's internal event log (`DL`) or the Contact ID dialer report buffer (`DR`).

**1. Panel Event Log (`"source": "DL"`):**
```json
{
  "source": "DL",
  "timestamp": "2026-12-13 17:10:22",
  "eventcode": 1,
  "partition": 1,
  "stayprofile": 2,
  "zonenumber": 0,
  "msg": "Partition 1 Stay Armed (Profile 2)"
}
```

**2. Contact ID Dialer Report (`"Source": "DR"`):**
*Note: `eventstate` is `1` for Event/Opening (e.g. Disarm or Alarm Trigger) and `3` for Restore/Closing (e.g. Arm or Alarm Restore).*
```json
{
  "Source": "DR",
  "Account": "0001",
  "eventstate": 3,
  "eventcode": 441,
  "partition": 1,
  "target": 132,
  "msg": "Partition 1 Stay Armed by User 2"
}
```
