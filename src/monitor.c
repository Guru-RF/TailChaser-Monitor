// SPDX-License-Identifier: GPL-3.0-or-later
#include "monitor.h"
#include "tc/util.h"
#include "tc/vad.h"

#include <fnmatch.h>
#include <inttypes.h>
#include <math.h>
#include <opus.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

// Some Opus modes saturate positive samples at INT16_MAX / 32768 even when
// decoding to float. Treat either rail of a 16-bit output as full scale.
#define FULL_SCALE (32767.0 / 32768.0)

struct Decoder {
    OpusDecoder *opus;
    vad_t vad;
    int16_t block[BLOCK];
    int used, tone_ms, quiet_ms;
    double peak;
};

double db(double amplitude)
{
    if (amplitude >= FULL_SCALE && amplitude <= 1) return 0;
    return 20.0 * log10(fmax(amplitude, 1e-6));
}

double rms(Power p)
{
    return p.samples ? sqrt(p.energy / p.samples) : 0;
}

void record(Monitor *m, Kind kind, const char *label, const char *fmt, ...)
{
    Entry *e = &m->history[m->next++ % LOG_SIZE];
    e->kind = kind;
    snprintf(e->label, sizeof e->label, "%s", label);
    va_list args;
    va_start(args, fmt);
    vsnprintf(e->text, sizeof e->text, fmt, args);
    va_end(args);
    // Keep remote strings on one line, including in files viewed outside curses.
    for (unsigned char *p = (unsigned char *)e->text; *p; ++p)
        if (*p < ' ' || *p == 127) *p = ' ';
    time_t t = time(NULL);
    struct tm tm;
    localtime_r(&t, &tm);
    char date[16];
    strftime(date, sizeof date, "%F", &tm);
    strftime(e->time, sizeof e->time, "%T", &tm);
    char line[480];
    snprintf(line, sizeof line, "%s %s TG %u %-9s %s\n", date, e->time, m->tg, e->label, e->text);
    if (m->plain) { fputs(line, stdout); fflush(stdout); }
    if (m->file && (fputs(line, m->file) == EOF || fflush(m->file) == EOF)) {
        fclose(m->file);
        m->file = NULL;
        record(m, FAULT, "LOG ERROR", "Write failed. File logging stopped.");
    }
}

static void analyze_block(Monitor *m)
{
    Node *node = m->nodes;
    Reading *r = &node->reading;
    struct Decoder *d = m->decoder;
    vad_frame_t frame;
    r->speech = vad_process(&d->vad, d->block, BLOCK, &frame);
    d->tone_ms = frame.tone ? d->tone_ms + 20 : 0;
    d->quiet_ms = frame.level_db < -60 ? d->quiet_ms + 20 : 0;
    if (d->tone_ms == 300)
        record(m, ALERT, "TONE", "%s  sustained tone, %.1f dBFS", node->call, frame.level_db);
    if (d->quiet_ms == 1000)
        record(m, ALERT, "SILENCE", "%s  1 s below -60 dBFS in the speech band", node->call);
}

// Measure floating-point decoder output before saturating the VAD's 16-bit input.
// Opus can legitimately reconstruct peaks above 0 dBFS.
static void samples(Monitor *m, const float *pcm, int n, uint64_t now)
{
    Node *node = m->nodes;
    Reading *r = &node->reading;
    struct Decoder *d = m->decoder;
    double packet_peak = 0, energy = 0;
    double ceiling = fmin(FULL_SCALE, pow(10, m->ceiling / 20));
    unsigned clips = 0;
    for (int i = 0; i < n; ++i) {
        double x = pcm[i], a = fabs(x);
        energy += x * x;
        if (a > packet_peak) packet_peak = a;
        if (a >= CLIP_LEVEL) ++clips;
        if (a > d->peak) d->peak = a;
        d->block[d->used++] = (int16_t)lrint(fmin(32767, fmax(-32768, x * 32768)));
        if (d->used == BLOCK) {
            if (d->peak >= ceiling) ++r->ceil_frames;
            analyze_block(m);
            d->used = 0;
            d->peak = 0;
        }
    }
    node->audio_at = now;
    node->total.energy += energy;
    node->total.samples += n;
    r->power.energy += energy;
    r->power.samples += n;
    // Fast attack, ~200 ms release. Measurements above do not use ballistics.
    double release = exp(-(double)n / (0.20 * RATE));
    r->meter = fmax(sqrt(energy / n), r->meter * release);
    r->fast_peak = fmax(packet_peak, r->fast_peak * release);
    if (packet_peak >= r->hold || now >= r->hold_until) {
        r->hold = packet_peak;
        r->hold_until = now + 1000;
    }
    if (r->peak < ceiling && packet_peak >= ceiling)
        record(m, ALERT, "PEAK", "%s  %+.1f dBFS reached %+.1f dBFS ceiling",
               node->call, db(packet_peak), m->ceiling);
    if (packet_peak > r->peak) r->peak = packet_peak;
    // Alert once per transmission, but count every sample, including later packets.
    if (clips && !r->clipped)
        record(m, FAULT, "CLIP", "%s  %+.2f dBFS at decoder output", node->call, db(packet_peak));
    r->clipped += clips;
    node->clip_samples += clips;
    m->clips += clips;
}

static void decode(Monitor *m, const Event *ev, uint64_t now)
{
    float pcm[RATE * 120 / 1000]; // maximum Opus packet duration
    int n = ev->len > 0 && ev->len <= (int)sizeof ev->opus ?
        opus_decode_float(m->decoder->opus, ev->opus, ev->len, pcm, (int)(sizeof pcm / sizeof *pcm), 0) : -1;
    if (n <= 0) {
        if (!m->nodes->reading.errors++)
            record(m, FAULT, "DECODE", "%s  invalid Opus packet", m->talker);
        return;
    }
    samples(m, pcm, n, now);
}

static void finish(Monitor *m, uint64_t now, bool interrupted)
{
    if (m->stopping) now = m->stopping;
    else if (m->flushed) now = m->flushed;
    m->stopping = m->flushed = 0;
    m->talker[0] = 0;
    if (!m->decoder) return; // ignored by the callsign filter
    Node *node = m->nodes;
    Reading *r = &node->reading;
    struct Decoder *d = m->decoder;
    if (d->used && db(d->peak) >= m->ceiling) ++r->ceil_frames;
    node->last = now;
    double seconds = (now - node->started) / 1000.0;
    r->incomplete = interrupted || r->errors || r->gaps;
    if (!r->power.samples) {
        record(m, FAULT, "NO AUDIO", "%s  %.2f s PTT, no decoded audio%s",
               node->call, seconds, interrupted ? " (interrupted)" : "");
    } else {
        if (r->incomplete) {
            record(m, FAULT, "PARTIAL", "%s  %u missing UDP, %u decode errors%s",
                   node->call, r->gaps, r->errors, interrupted ? ", interrupted" : "");
        } else if (!r->speech) {
            r->no_voice = true;
            ++node->silent_ptts;
            ++m->no_voice;
            record(m, NOVOICE, "NO VOICE", "%s  %.2f s PTT, %s", node->call, seconds,
                   vad_describe(vad_stats(&d->vad)));
        }
        record(m, LEVEL, "END", "%s %.2fs AVG %.1f RMS %.1f PEAK %.1f CEIL %u CLIP %" PRIu64,
               node->call, seconds, db(rms(node->total)), db(rms(r->power)), db(r->peak),
               r->ceil_frames, r->clipped);
    }
    opus_decoder_destroy(d->opus);
    free(d);
    m->decoder = NULL;
}

static void start(Monitor *m, const char *call, uint64_t now)
{
    if (*m->talker && !m->stopping && !m->flushed && !strcasecmp(m->talker, call)) return;
    if (*m->talker) finish(m, now, !m->stopping && !m->flushed);
    int buffered = m->buffered;
    m->buffered = 0;
    if (!*call || strlen(call) >= sizeof m->talker) return;
    strcpy(m->talker, call);
    if (fnmatch(m->pattern, call, FNM_CASEFOLD)) return;

    struct Decoder *d = calloc(1, sizeof *d);
    if (!d || !(d->opus = opus_decoder_create(RATE, 1, NULL))) {
        free(d);
        record(m, FAULT, "ERROR", "Cannot allocate Opus decoder");
        return;
    }
    m->decoder = d;
    vad_params_t params;
    vad_default_params(&params);
    vad_init(&d->vad, &params);

    int i = 0;
    while (i < m->count && strcasecmp(m->nodes[i].call, call)) ++i;
    Node node = {0};
    if (i < m->count) node = m->nodes[i];
    else if (i == MAX_NODES) --i;
    else ++m->count;
    strcpy(node.call, call);
    node.started = now;
    node.audio_at = 0;
    node.reading = (Reading){0};
    ++node.transmissions;
    ++m->ptts;
    memmove(m->nodes + 1, m->nodes, (size_t)i * sizeof node);
    m->nodes[0] = node;
    record(m, PTT, "PTT", "%s  keyed up", call);
    for (i = 0; i < buffered; ++i)
        if (now - m->early[i].at <= 160) decode(m, &m->early[i].event, now);
}

void tick(Monitor *m, uint64_t now)
{
    // A UDP flush or TCP stop may be the only release indication that arrives.
    if ((m->stopping && now - m->stopping >= 120) ||
        (m->flushed && now - m->flushed >= 250)) finish(m, now, false);
}

void handle(Monitor *m, const Event *ev, uint64_t now)
{
    tick(m, now);
    switch (ev->type) {
    case EV_INFO:
        record(m, SYS, "LINK", "%s", ev->text);
        break;
    case EV_UP:
        m->connected = true;
        record(m, SYS, "READY", "%s", ev->text);
        break;
    case EV_DOWN:
        if (*m->talker) finish(m, now, !m->stopping && !m->flushed);
        m->buffered = 0;
        m->connected = false;
        record(m, FAULT, "OFFLINE", "%s", ev->text);
        break;
    case EV_START:
        if (ev->tg == m->tg) start(m, ev->text, now);
        break;
    case EV_STOP:
        if (ev->tg == m->tg && *m->talker && !strcasecmp(ev->text, m->talker)) {
            m->stopping = now;
            if (m->flushed) finish(m, now, false);
        }
        break;
    case EV_FLUSH:
        // A short kerchunk can arrive in full (audio + flush) before its
        // TCP start. Keep its bounded pre-roll until the callsign arrives.
        if (m->stopping) finish(m, now, false);
        else if (*m->talker && (!m->decoder || m->nodes->audio_at)) m->flushed = now;
        break;
    case EV_OPUS:
        if (!*m->talker || m->flushed) {
            if (m->buffered == EARLY_PACKETS) {
                memmove(m->early, m->early + 1, (EARLY_PACKETS - 1) * sizeof *m->early);
                --m->buffered;
            }
            m->early[m->buffered].event = *ev;
            m->early[m->buffered++].at = now;
        } else if (m->decoder) decode(m, ev, now);
        break;
    case EV_GAP:
        if (m->decoder) {
            Reading *r = &m->nodes->reading;
            if (!r->gaps)
                record(m, FAULT, "GAP", "%s  UDP sequence gap (%u missing)", m->talker, ev->lost);
            r->gaps += ev->lost;
        }
        break;
    }
}

void close_monitor(Monitor *m)
{
    if (*m->talker) finish(m, mono_ms(), !m->stopping && !m->flushed);
    if (m->file) fclose(m->file);
}
