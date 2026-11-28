// SPDX-License-Identifier: Apache-2.0
// SPDX-FileCopyrightText: The Guardrails ADR Authors

#ifndef GRDR_DRIVER_PROTOCOL_H
#define GRDR_DRIVER_PROTOCOL_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef GRDR_BRAND_NS_CAP_W
#define GRDR_BRAND_NS_CAP_W L"Grdr"
#endif
#ifndef GRDR_DRIVER_ALTITUDE_W
#define GRDR_DRIVER_ALTITUDE_W L"370500"
#endif

#define GRDR_DRIVER_PROTOCOL_MAGIC_BYTES { 'G', 'R', 'D', 'R', 'W', 'M', '0', '1' }
#define GRDR_DRIVER_FLOOR_MAGIC_BYTES { 'G', 'R', 'D', 'R', 'F', 'L', 'T', '1' }
#define GRDR_DRIVER_PROTOCOL_VERSION 1u
#define GRDR_DRIVER_REPLY_DEADLINE_MS 50u
#define GRDR_MAX_DRIVER_PAYLOAD_LEN (64u * 1024u)
#define GRDR_MAX_EARLY_BUGCHECKS 2u
#define GRDR_UPTIME_RESET_MS (10u * 60u * 1000u)

#define GRDR_MSG_PROCESS_CREATE 1u
#define GRDR_MSG_FILE_PRE_CREATE 2u
#define GRDR_MSG_WFP_CONNECT 3u
#define GRDR_MSG_FLOOR_VERDICT 4u
#define GRDR_MSG_FILE_SET_INFO 5u
#define GRDR_MSG_TRACKED_PID_SYNC 6u
#define GRDR_MSG_FLOOR_TABLE_SYNC 7u

#define GRDR_VERDICT_ALLOW 0u
#define GRDR_VERDICT_DENY 1u
#define GRDR_VERDICT_ASK 2u

#define GRDR_PORT_NAME L"\\" GRDR_BRAND_NS_CAP_W L"DriverPort"
#define GRDR_ACTIVITY_ALTITUDE GRDR_DRIVER_ALTITUDE_W

typedef struct GrdrDriverProtocolHeader {
    uint8_t magic[8];
    uint32_t version;
    uint32_t message_kind;
    uint32_t payload_len;
    uint32_t reply_deadline_ms;
} GrdrDriverProtocolHeader;

typedef struct GrdrDriverVerdictReply {
    GrdrDriverProtocolHeader header;
    uint32_t verdict;
    uint32_t flags;
} GrdrDriverVerdictReply;

typedef struct GrdrTrackedPidSync {
    GrdrDriverProtocolHeader header;
    uint32_t pid;
    uint32_t add_flag;
} GrdrTrackedPidSync;

typedef struct GrdrKernelFloorPattern {
    uint32_t action_bit;
    uint32_t verdict;
    wchar_t substring[64];
} GrdrKernelFloorPattern;

#ifdef __cplusplus
}
#endif

#endif
