// SPDX-License-Identifier: GPL-3.0-or-later
#include "monitor.h"

#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <opus.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static Monitor m;
static uint64_t now = 10000;
static OpusEncoder *encoder;

static void reset(void)
{
    assert(!m.decoder);
    memset(&m, 0, sizeof m);
    m.pattern = "on0*";
    m.tg = 1745;
    m.ceiling = -1;
}

static void talk(EventType type, uint32_t tg, const char *call)
{
    Event e = { .type = type, .tg = tg };
    snprintf(e.text, sizeof e.text, "%s", call);
    handle(&m, &e, now);
}

static void key(const char *call)
{
    opus_encoder_ctl(encoder, OPUS_RESET_STATE);
    talk(EV_START, m.tg, call);
}

static void release(void)
{
    talk(EV_STOP, m.tg, m.talker);
    handle(&m, &(Event){ .type = EV_FLUSH }, now);
    assert(!m.decoder && !*m.talker);
}

static int messages(const char *label)
{
    int n = 0;
    for (uint64_t i = 0; i < m.next && i < LOG_SIZE; ++i)
        n += strcmp(m.history[i].label, label) == 0;
    return n;
}

static void audio(double gain, int ms, int packets)
{
    float pcm[3*BLOCK];
    int n = ms*RATE/1000;
    assert(n <= (int)(sizeof pcm / sizeof *pcm));
    for (int j = 0; j < packets; ++j) {
        for (int i = 0; i < n; ++i) pcm[i] = gain*sin(2*M_PI*1000*i/RATE);
        Event ev = { .type = EV_OPUS };
        ev.len = opus_encode_float(encoder, pcm, n, ev.opus, sizeof ev.opus);
        assert(ev.len > 0);
        handle(&m, &ev, now);
        now += ms;
    }
}

static void filters_and_levels(void)
{
    reset();
    talk(EV_START, 8, "ON0AAA");
    assert(!m.decoder && !*m.talker);
    key("ON4ABC");
    audio(1.2, 20, 10);
    release();
    assert(!m.count && !m.ptts && !m.clips && !m.next);
    key("ON0AAA");
    talk(EV_START, m.tg, "ON0AAA");
    assert(m.ptts == 1);
    audio(.5, 10, 100);
    talk(EV_STOP, 8, "ON0AAA");
    talk(EV_STOP, m.tg, "ON0BBB");
    assert(m.decoder && !m.stopping);
    release();
    assert(m.no_voice == 1 && messages("TONE") == 1 && messages("NO VOICE") == 1);
    Node *node = m.nodes;
    assert(node->total.samples == RATE);
    double avg = db(rms(node->total));
    assert(fabs(avg - (-9.03)) < 1.0);
    assert(fabs(db(node->reading.peak) - (-6.02)) < 1.5);
    assert(!node->reading.clipped && !node->reading.ceil_frames);
    key("ON0BBB");
    audio(0, 60, 20);
    release();
    assert(messages("SILENCE") == 1 && m.count == 2 && m.no_voice == 2);
    key("ON0AAA");
    audio(0, 20, 50);
    release();
    assert(m.count == 2 && m.ptts == 3 && node->transmissions == 2 && node->silent_ptts == 2);
    assert(fabs(db(rms(node->total)) - (avg - 3.0103)) < 0.1);
    assert(db(rms(node->reading.power)) < -80);
    assert(messages("END") == 3);
    assert(strstr(m.history[m.next-1].text, "PEAK"));
    assert(strstr(m.history[m.next-1].text, "CLIP"));
}

static void clipping(void)
{
    reset();
    key("ON0HOT");
    OpusDecoder *reference = opus_decoder_create(RATE, 1, NULL);
    assert(reference);
    uint64_t expected = 0, near = 0, over = 0;
    for (int j = 0; j < 50; ++j) {
        // Clip the source, then attenuate it before Opus as a node might.
        // The reconstructed peaks need not hit the exact 16-bit rails.
        float src[BLOCK], pcm[BLOCK];
        for (int i = 0; i < BLOCK; ++i) {
            double x = 1.6 * sin(2 * M_PI * 1000 * i / RATE);
            src[i] = (0.87 + j * 0.003) * fmax(-1, fmin(1, x));
        }
        Event ev = { .type = EV_OPUS };
        ev.len = opus_encode_float(encoder, src, BLOCK, ev.opus, sizeof ev.opus);
        assert(ev.len > 0);
        assert(opus_decode_float(reference, ev.opus, ev.len, pcm, BLOCK, 0) == BLOCK);
        for (int i = 0; i < BLOCK; ++i) {
            double sample = pcm[i] * 32768.0;
            if (sample >= 32000 || sample <= -32000) {
                ++expected;
                if (fabs(sample) < 32767) ++near;
                else ++over;
            }
        }
        handle(&m, &ev, now);
        now += 20;
        assert(m.nodes->reading.clipped == expected);
        assert(m.nodes->clip_samples == expected && m.clips == expected);
    }
    opus_decoder_destroy(reference);
    release();
    assert(near && over && messages("CLIP") == 1);
    char end[48];
    snprintf(end, sizeof end, "CLIP %" PRIu64, expected);
    assert(strstr(m.history[m.next-1].text, end));

    // A warning ceiling crossing alone doesn't imply a clipped sample.
    m.ceiling = -12;
    key("ON0OTHER");
    audio(.5, 20, 10);
    release();
    assert(m.nodes->reading.ceil_frames && !m.nodes->clip_samples && m.clips == expected);
    key("ON0HOT");
    audio(0, 20, 8);
    release();
    assert(!m.nodes->reading.clipped && strstr(m.history[m.next-1].text, "CLIP 0"));
    assert(m.nodes->clip_samples == expected && m.clips == expected && messages("CLIP") == 1);
    key("ON0OTHER");
    audio(1.2, 20, 10);
    release();
    assert(messages("CLIP") == 2 && m.nodes->reading.clipped);
    assert(m.nodes->clip_samples == m.nodes->reading.clipped);
    assert(m.clips == expected + m.nodes->clip_samples);
    key("ON0HOT");
    audio(1.2, 20, 10);
    release();
    assert(m.nodes->reading.clipped && messages("CLIP") == 3);
    assert(m.nodes->clip_samples == expected + m.nodes->reading.clipped);
    assert(m.clips == m.nodes[0].clip_samples + m.nodes[1].clip_samples);
}

static void boundaries(void)
{
    reset();
    audio(0, 20, 1); // UDP first
    key("ON0FIRST");
    assert(m.nodes[0].reading.power.samples == BLOCK);
    talk(EV_STOP, m.tg, "ON0FIRST");
    audio(0, 20, 2); // TCP stop before last datagrams
    tick(&m, now+140);
    now += 200;
    assert(!m.decoder && m.nodes[0].reading.power.samples == 3*BLOCK);
    audio(.9, 20, 1);
    now += 1000;
    key("ON0EMPTY");
    release();
    assert(messages("NO AUDIO") == 1 && m.no_voice == 1);
    key("ON0GAP");
    audio(0, 20, 4);
    handle(&m, &(Event){ .type = EV_GAP, .lost = 2 }, now);
    handle(&m, &(Event){ .type = EV_OPUS, .len = 1, .opus = { 0xff } }, now);
    release();
    assert(messages("GAP") && messages("DECODE") && messages("PARTIAL"));
    assert(m.no_voice == 1 && m.nodes->reading.incomplete);
    key("ON0CUT");
    audio(0, 20, 5);
    handle(&m, &(Event){ .type = EV_DOWN, .text = "disconnected" }, now);
    assert(m.no_voice == 1 && !m.decoder && m.nodes->reading.incomplete);
    key("ON0FIRST");
    audio(.2, 20, 10);
    handle(&m, &(Event){ .type = EV_FLUSH }, now);
    talk(EV_STOP, m.tg, "ON0FIRST");
    assert(!m.decoder && messages("END") == 4);
    // A one-frame PTT may finish on UDP before TCP delivers its start.
    audio(0, 20, 1);
    handle(&m, &(Event){ .type = EV_FLUSH }, now);
    key("ON0SHORT");
    talk(EV_STOP, m.tg, m.talker);
    now += 150;
    tick(&m, now);
    assert(!m.decoder && m.nodes->reading.no_voice && m.nodes->reading.power.samples == BLOCK);
    // TCP stop is missing, but the audio stream explicitly flushed.
    key("ON0FLUSH");
    audio(0, 20, 4);
    handle(&m, &(Event){ .type = EV_FLUSH }, now);
    now += 300;
    tick(&m, now);
    assert(!m.decoder && m.nodes->reading.no_voice);
    // A late flush from the previous call cannot mute the next speaker.
    key("ON0PREV");
    audio(0, 20, 4);
    talk(EV_STOP, m.tg, m.talker);
    key("ON0NEXT");
    handle(&m, &(Event){ .type = EV_FLUSH }, now);
    audio(.25, 20, 8);
    release();
    assert(m.nodes->reading.power.samples == 8*BLOCK);
}

static void demo(void)
{
    reset();
    for (int i = 0; i < 960; ++i, now += 20) demo_tick(&m, now);
    assert(!m.decoder);
    assert(m.count == 6 && m.ptts == 7);
    assert(m.nodes->reading.speech && !m.nodes->reading.no_voice);
    assert(m.no_voice == 3 && messages("TONE") == 1);
    assert(messages("PEAK") == 1 && messages("CLIP") == 1);
    assert(messages("GAP") == 1 && messages("PARTIAL") == 1);
    for (int i = 0; i < m.count; i++) {
        if (!strcmp(m.nodes[i].call, "ON0D03")) {
            assert(m.nodes[i].reading.ceil_frames > 0);
            assert(m.nodes[i].reading.clipped > 0);
        }
    }
    demo_close();
}

static void history(void)
{
    reset();
    m.file = tmpfile();
    assert(m.file);
    for (int i = 0; i < LOG_SIZE+7; ++i) record(&m, SYS, "TEST", "%d", i);
    assert(m.next == LOG_SIZE+7 && !strcmp(m.history[7].text, "7"));
    assert(atoi(m.history[6].text) == LOG_SIZE+6);
    rewind(m.file);
    char line[512];
    int n = 0;
    while (fgets(line, sizeof line, m.file)) {
        assert(strstr(line, "TG 1745 TEST"));
        ++n;
    }
    assert(n == LOG_SIZE+7);
    close_monitor(&m);
}

static void config(void)
{
    char path[] = "/tmp/tx-mon-conf.XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    assert(dprintf(fd, "[reflector]\nhost=localhost:5301 # test\ncallsign=on0tst-m\n"
                       "auth_key=\"secret # with spaces\"\nprotocol=2\n") > 0);
    close(fd);
    Config c;
    assert(load_config(&c, path));
    unlink(path);
    assert(c.legacy && c.port == 5301 && !strcmp(c.key, "secret # with spaces"));
    assert(!strcmp(c.call, "ON0TST-M") && !strcmp(c.host, "localhost"));
    uint32_t tg;
    assert(number("4294967295", UINT32_MAX, &tg) && tg == UINT32_MAX);
    assert(!number("4294967296", UINT32_MAX, &tg));
    assert(!number("1foo", UINT32_MAX, &tg) && !number("0", UINT32_MAX, &tg));
}

int main(void)
{
    encoder = opus_encoder_create(RATE, 1, OPUS_APPLICATION_AUDIO, NULL);
    assert(encoder);
    opus_encoder_ctl(encoder, OPUS_SET_BITRATE(40000));
    config();
    filters_and_levels();
    clipping();
    boundaries();
    demo();
    history();
    opus_encoder_destroy(encoder);
    puts("PASS  config, TG/glob, Opus levels, clip counts, speech, artifacts, PTT boundaries, history and file log");
}
