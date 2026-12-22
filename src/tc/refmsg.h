/* SPDX-License-Identifier: GPL-3.0-or-later */
/* TailChaser, see LICENSE and AUTHORS */
/* TailChaser — SvxReflector v3 message framing (pack/parse).
 *
 * Mirrors SVXConnect-OSX/SVXConnect/Protocol/ReflectorMessages.swift, which in
 * turn matches SvxLink's ReflectorMsg.h. All integers are BIG-ENDIAN; strings
 * are [u16 length][utf8 bytes].
 *
 * The TCP transport frame in client.c is:
 *     [u32 BE frame_length][ payload ]
 * where the payload begins with [u16 BE type].
 */
#ifndef SMARTSPOT_REFMSG_H
#define SMARTSPOT_REFMSG_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

/* Protocol version we speak. */
#define REFMSG_PROTO_MAJOR 3
#define REFMSG_PROTO_MINOR 0

/* TCP control message types (ReflectorMsg.h). */
enum {
    RT_HEARTBEAT               = 1,
    RT_PROTO_VER               = 5,
    RT_PROTO_VER_DOWNGRADE     = 6,
    RT_AUTH_CHALLENGE          = 10,
    RT_AUTH_RESPONSE           = 11,
    RT_AUTH_OK                 = 12,
    RT_ERROR                   = 13,
    RT_START_ENCRYPTION_REQUEST= 14,
    RT_START_ENCRYPTION        = 15,
    RT_CLIENT_CSR_REQUEST      = 16,
    RT_CLIENT_CSR              = 17,
    RT_CLIENT_CERT             = 18,
    RT_CA_INFO                 = 19,
    RT_CA_BUNDLE_REQUEST       = 20,
    RT_CA_BUNDLE_RESPONSE      = 21,
    RT_SERVER_INFO             = 100,
    RT_NODE_LIST               = 101,
    RT_NODE_INFO               = 111,
    RT_NODE_JOINED             = 102,
    RT_NODE_LEFT               = 103,
    RT_TALKER_START            = 104,
    RT_TALKER_STOP             = 105,
    RT_SELECT_TG               = 106,
    RT_TG_MONITOR              = 107,
    RT_SIGNAL_STRENGTH         = 112,
    RT_TX_STATUS               = 113,
    RT_START_UDP_ENCRYPTION    = 114,
};

/* UDP message types. */
enum {
    RU_HEARTBEAT          = 1,
    RU_AUDIO              = 101,
    RU_FLUSH_SAMPLES      = 102,
    RU_ALL_SAMPLES_FLUSHED= 103,
};

#endif
