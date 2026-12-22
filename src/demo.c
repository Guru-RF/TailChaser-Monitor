// SPDX-License-Identifier: GPL-3.0-or-later
// Local test signals go through the same Opus and PTT paths as network audio.
#include "monitor.h"

#include <math.h>
#include <opus.h>
#include <stdlib.h>

enum Signal { VOICE, SILENT, HOT, TONE, NOISE, LOSS };

static const struct {
    const char *call;
    enum Signal signal;
    int blocks;
} script[] = {
    {"ON0D01", VOICE, 170}, {"ON0D02", SILENT, 65}, {"ON0D03", HOT, 130},
    {"ON0D04", TONE, 60}, {"ON0D05", NOISE, 55}, {"ON0D06", LOSS, 100},
    {"ON0D01", VOICE, 105}, {"ON4DEMO", VOICE, 80}
};

static OpusEncoder *encoder;
static unsigned step;
static int block;
static uint64_t next;
static double phase;

static void generate(enum Signal signal, float *out)
{
    for (int i = 0; i < BLOCK; ++i) {
        double t = (block * BLOCK + i) / (double)RATE;
        double pitch = 145 + 22 * sin(13 * t) + 10 * sin(4 * t);
        phase += 2 * M_PI * pitch / RATE;
        double env = 0.56 + 0.31 * sin(20 * t) + 0.13 * cos(7 * t);
        double vowel = .32 * sin(3 * phase) + .36 * sin(4 * phase) + .25 * sin(6 * phase)
                     + .21 * sin(9 * phase) + .18 * sin(13 * phase);
        switch (signal) {
        case SILENT: out[i] = 0; break;
        case TONE: out[i] = .25 * sin(2 * M_PI * 1000 * t); break;
        case NOISE: out[i] = .05 * (rand() / (double)RAND_MAX - .5); break;
        default: out[i] = (signal == HOT ? 1.7 : .57) * env * vowel; break;
        }
    }
}

void demo_tick(Monitor *m, uint64_t now)
{
    if (!encoder) {
        encoder = opus_encoder_create(RATE, 1, OPUS_APPLICATION_AUDIO, NULL);
        if (!encoder) { record(m, FAULT, "ERROR", "Cannot start demo encoder"); return; }
        opus_encoder_ctl(encoder, OPUS_SET_BITRATE(32000));
        handle(m, &(Event){ .type = EV_UP, .text = "DEMO / locally generated Opus, no network" }, now);
        next = now;
    }
    if (now > next + 500) next = now;
    while (now >= next) {
        Event e = { .tg = m->tg };
        snprintf(e.text, sizeof e.text, "%s", script[step].call);
        if (!block) {
            opus_encoder_ctl(encoder, OPUS_RESET_STATE);
            e.type = EV_START;
            handle(m, &e, next);
        }
        if (block == script[step].blocks) {
            e.type = EV_STOP;
            handle(m, &e, next);
            handle(m, &(Event){ .type = EV_FLUSH }, next);
            block = 0;
            step = (step + 1) % (sizeof script / sizeof *script);
            next += 500;
            continue;
        }
        float pcm[BLOCK];
        generate(script[step].signal, pcm);
        e.type = EV_OPUS;
        e.len = opus_encode_float(encoder, pcm, BLOCK, e.opus, sizeof e.opus);
        if (script[step].signal == LOSS && block == 25)
            handle(m, &(Event){ .type = EV_GAP, .lost = 1 }, next);
        else handle(m, &e, next);
        ++block;
        next += 20;
    }
}

void demo_close(void)
{
    if (encoder) opus_encoder_destroy(encoder);
}
