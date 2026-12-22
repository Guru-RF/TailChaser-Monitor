// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#define EARLY_PACKETS 8
#define MAX_NODES 4096
#define CALL_LEN 64
#define LOG_SIZE 4096
#define RATE 16000
#define BLOCK (RATE / 50) // 20 ms
// Match TailChaser's input overload threshold. Opus can move a peak just
// below either 16-bit rail even when the source has been clipped.
#define CLIP_LEVEL (32000.0 / 32768.0)

typedef struct {
    char host[256], domain[256], call[CALL_LEN], key[256], email[128], pki[384];
    uint16_t port;
    bool legacy, verify;
} Config;

bool load_config(Config *cfg, const char *path);
bool number(const char *s, uint32_t max, uint32_t *out);
bool normalize_call(char *call);
bool default_pki(Config *cfg);
int setup_config(const char *path);
int enroll_certificate(const Config *cfg);

// Single ordered local socket. The UI never waits on DNS, TLS or reconnects.
typedef enum { EV_INFO, EV_UP, EV_DOWN, EV_START, EV_STOP, EV_OPUS, EV_FLUSH, EV_GAP } EventType;
typedef struct {
    EventType type;
    uint32_t tg, lost;
    int len;
    union {
        char text[320];
        unsigned char opus[2048];
    };
} Event;

_Noreturn void receive_link(int fd, const Config *cfg, uint32_t tg);

typedef enum { SYS, PTT, LEVEL, ALERT, FAULT, NOVOICE } Kind;
typedef struct {
    Kind kind;
    char time[9], label[12], text[384];
} Entry;

typedef struct {
    uint64_t samples;
    double energy;
} Power;

typedef struct {
    Power power;
    double peak, meter, fast_peak, hold; // linear amplitudes
    uint64_t hold_until, clipped; // clipped samples in this PTT
    unsigned ceil_frames, gaps, errors;
    bool speech, incomplete, no_voice;
} Reading;

typedef struct {
    char call[CALL_LEN];
    uint64_t started, last, audio_at;
    uint64_t clip_samples; // session total for this callsign
    unsigned transmissions, silent_ptts;
    Power total;
    Reading reading; // current PTT or most recent completed PTT
} Node;

typedef struct {
    uint32_t tg;
    const char *pattern;
    double ceiling;
    Node nodes[MAX_NODES]; // most recently keyed first
    int count;
    bool connected, plain;
    char talker[CALL_LEN]; // includes unselected callsigns for stream boundaries
    struct Decoder *decoder;
    // UDP can lead TCP at key-up and trail it at release.
    struct { Event event; uint64_t at; } early[EARLY_PACKETS];
    int buffered;
    uint64_t stopping, flushed;
    uint64_t ptts, no_voice, clips; // clips counts samples across matching nodes
    Entry history[LOG_SIZE];
    uint64_t next;
    FILE *file;
} Monitor;

double db(double amplitude);
double rms(Power power);
void record(Monitor *m, Kind kind, const char *label, const char *fmt, ...)
    __attribute__((format(printf, 4, 5)));
void handle(Monitor *m, const Event *ev, uint64_t now);
void tick(Monitor *m, uint64_t now);
void close_monitor(Monitor *m);
void demo_tick(Monitor *m, uint64_t now);
void demo_close(void);

void ui_start(void);
void ui_draw(const Monitor *m, const char *name, uint64_t now);
bool ui_input(const Monitor *m);
void ui_close(void);
