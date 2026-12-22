// SPDX-License-Identifier: GPL-3.0-or-later
#include "monitor.h"

#include <inttypes.h>
#include <math.h>
#include <ncurses.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { NORMAL, MUTED, ACCENT, GREEN, AMBER, RED, PURPLE, STRIP, BADGE };
static struct {
    bool colors, utf8, nodes, hold, help;
    int node_offset, node_rows, log_rows;
    uint64_t top, live_top;
} ui;

static int min(int a, int b) { return a < b ? a : b; }
static int max(int a, int b) { return a > b ? a : b; }

static void style(int color, bool bold)
{
    attrset((ui.colors ? COLOR_PAIR(color) : color == STRIP || color == BADGE ? A_REVERSE : 0)
            | (bold ? A_BOLD : 0));
}

static void label(int y, int x, int w, int color, bool bold, const char *fmt, ...)
    __attribute__((format(printf, 6, 7)));

static void label(int y, int x, int w, int color, bool bold, const char *fmt, ...)
{
    if (y < 0 || y >= LINES || x < 0 || x >= COLS || w < 1) return;
    char text[640];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    style(color, bold);
    mvaddnstr(y, x, text, min(w, COLS - x));
}

static void strip(int y)
{
    style(STRIP, false);
    mvhline(y, 0, ' ', COLS);
}

void ui_start(void)
{
    initscr();
    cbreak();
    noecho();
    curs_set(0);
    keypad(stdscr, true);
    nodelay(stdscr, true);
    set_escdelay(40);
    ui.utf8 = MB_CUR_MAX > 1;
    ui.colors = has_colors() && start_color() == OK && COLOR_PAIRS > BADGE;
    if (ui.colors) {
        use_default_colors();
        bool rich = COLORS >= 256;
        init_pair(MUTED, rich ? 245 : COLOR_WHITE, -1);
        init_pair(ACCENT, rich ? 81 : COLOR_CYAN, -1);
        init_pair(GREEN, rich ? 78 : COLOR_GREEN, -1);
        init_pair(AMBER, rich ? 221 : COLOR_YELLOW, -1);
        init_pair(RED, rich ? 203 : COLOR_RED, -1);
        init_pair(PURPLE, rich ? 177 : COLOR_MAGENTA, -1);
        init_pair(STRIP, rich ? 253 : COLOR_WHITE, rich ? 236 : COLOR_BLUE);
        init_pair(BADGE, COLOR_BLACK, rich ? 81 : COLOR_CYAN);
    }
}

void ui_close(void)
{
    endwin();
}

static int position(double level, int width)
{
    return min(width, max(0, (int)lround((level + 60) * width / 60)));
}

static void meter(int y, int x, int width, double value, double hold, double ceiling, bool live)
{
    int fill = position(db(value), width);
    int peak = min(width-1, position(db(hold), width));
    for (int i = 0; i < width; ++i) {
        double level = -60 + 60.0 * (i+1) / width;
        bool mark = i == peak && db(hold) > -60;
        int color = level >= ceiling || level >= -9 ? AMBER : GREEN;
        if (i == fill-1 && value >= CLIP_LEVEL) color = RED;
        if (!live || (i >= fill && !mark)) color = MUTED;
        if (mark) color = hold >= CLIP_LEVEL ? RED : live ? NORMAL : ACCENT;
        style(color, mark);
        if (mark) mvaddstr(y, x+i, ui.utf8 ? "│" : "|");
        else if (i < fill) mvaddstr(y, x+i, ui.utf8 ? "█" : "#");
        else mvaddstr(y, x+i, ui.utf8 ? "·" : ".");
    }
}

static void meters(const Monitor *m, uint64_t now)
{
    bool live = m->decoder != NULL;
    const Node *a = &m->nodes[0];
    const Reading *r = &a->reading;
    int width = COLS - 17;
    if (live) {
        const char *state = !r->power.samples ? "WAITING FOR AUDIO" :
                            r->speech ? "VOICE" : "LISTENING";
        label(1, 1, COLS-27, GREEN, true, "ON AIR  %s", a->call);
        label(1, COLS-27, 26, r->speech ? GREEN : ACCENT, true,
              "%17s %6.1fs", state, (now-a->started)/1000.0);
    } else {
        label(1, 1, COLS-23, m->connected ? NORMAL : AMBER, true, "%s",
              m->connected ? "Listening" : "Connecting to reflector");
        if (m->count && m->connected) label(1, 13, COLS-36, MUTED, false, "Last  %s", a->call);
    }
    bool fresh = live && r->power.samples && now-a->audio_at < 350;
    double hold = fresh && now <= r->hold_until ? r->hold : 0;
    for (int j = 0; j < 2; ++j) {
        double level = fresh ? (j ? r->fast_peak : r->meter) : 0;
        label(2+j, 1, 5, NORMAL, true, "%s", j ? "PEAK" : "RMS");
        meter(2+j, 7, width, level, j ? hold : 0, m->ceiling, fresh);
        int color = level >= CLIP_LEVEL ? RED : db(level) >= m->ceiling ? AMBER : NORMAL;
        if (fresh && db(level) > -100)
            label(2+j, COLS-8, 7, color, true, "%6.1f", db(level));
        else label(2+j, COLS-8, 7, MUTED, false, "    --");
    }
    for (int level = -60; level <= 0; level += 12)
        label(4, 7 + min(width-1, max(0, position(level, width)-1)), 4, MUTED, false, "%d", level);
    label(4, COLS-6, 5, MUTED, false, "dBFS");
}

static const char *state(const Node *a, bool live, int *color)
{
    const Reading *r = &a->reading;
    if (r->clipped) { *color = RED; return "CLIP"; }
    if (r->incomplete || r->errors || r->gaps) { *color = AMBER; return "PART"; }
    if (live) { *color = GREEN; return "LIVE"; }
    if (!r->power.samples) { *color = RED; return "EMPTY"; }
    if (r->no_voice) { *color = PURPLE; return "NO VOICE"; }
    if (r->ceil_frames) { *color = AMBER; return "HIGH"; }
    *color = MUTED;
    return "VOICE";
}

static void table(const Monitor *m, int y, uint64_t now)
{
    int first = ui.node_offset;
    strip(y);
    label(y, 0, 9, ui.nodes ? BADGE : STRIP, true, " NODES ");
    label(y, 8, 19, STRIP, false, "%d-%d / %d", m->count ? first+1 : 0,
          min(first + ui.node_rows, m->count), m->count);
    char summary[160];
    int len = snprintf(summary, sizeof summary, "%" PRIu64 " PTT   %" PRIu64 " no voice   %" PRIu64 " CLIP  ",
                       m->ptts, m->no_voice, m->clips);
    label(y, max(23, COLS-len), len, STRIP, false, "%s", summary);

    int span = COLS >= 74 ? 7 : 6;
    int stats = COLS - span*7 - 1;
    int age = COLS >= 74 ? 7 : 0;
    int name = min(23, stats-9-age);
    int bar = stats-name-9-age;
    label(y+1, 1, name-1, MUTED, true, "CALLSIGN");
    label(y+1, name, 8, MUTED, true, "STATE");
    if (age) label(y+1, name+9, 6, MUTED, true, " AGE");
    if (bar >= 10) label(y+1, stats-bar, bar-1, MUTED, true, "RMS / PK");
    const char *headers[] = { "AVG", "RMS", "PEAK", "CEIL", "CLIP", "PTT", "N/V" };
    for (int k = 0; k < 7; ++k)
        label(y+1, stats + k*span, span, MUTED, true, "%*s", span, headers[k]);
    if (!m->count) label(y+2, 1, COLS-2, MUTED, false, "Waiting for a matching PTT on TG %u", m->tg);
    for (int j = 0; j < ui.node_rows && j+first < m->count; ++j) {
        const Node *a = &m->nodes[first+j];
        const Reading *r = &a->reading;
        bool live = first+j == 0 && m->decoder;
        int row = y+2+j, color;
        const char *status = state(a, live, &color);
        label(row, 1, name-2, live ? ACCENT : NORMAL, true, "%s", a->call);
        label(row, name, 8, color, true, "%s", status);
        if (age) {
            uint64_t s = (now - (live ? a->started : a->last))/1000;
            label(row, name+9, 6, MUTED, false, "%4" PRIu64 "%s",
                  s < 60 ? s : s < 3600 ? s/60 : s/3600, s < 60 ? "s" : s < 3600 ? "m" : "h");
        }
        if (bar >= 10) meter(row, stats-bar, bar-1, rms(r->power), r->peak, m->ceiling, live);
        double levels[] = { rms(a->total), rms(r->power), r->peak };
        for (int k = 0; k < 3; ++k) {
            double v = db(levels[k]);
            int col = stats+k*span;
            if (!(k ? r->power.samples : a->total.samples))
                label(row, col, span, MUTED, false, "%*s", span, "--");
            else if (v <= -100) label(row, col, span, MUTED, false, "%*s", span, "<-99");
            else label(row, col, span, levels[k] >= CLIP_LEVEL ? RED : v >= m->ceiling ? AMBER : NORMAL, live,
                       "%*.1f", span, v);
        }
        uint64_t counts[] = { r->ceil_frames, a->clip_samples, a->transmissions, a->silent_ptts };
        int colors[] = { AMBER, RED, NORMAL, PURPLE };
        for (int k = 0; k < 4; ++k) {
            char num[24];
            snprintf(num, sizeof num, "%" PRIu64, counts[k]);
            if ((int)strlen(num) >= span) snprintf(num, sizeof num, "%.0fk", counts[k]/1000.0);
            label(row, stats+(k+3)*span, span, counts[k] ? colors[k] : MUTED, false, "%*s", span, num);
        }
    }
}

static uint64_t oldest(const Monitor *m)
{
    return m->next > LOG_SIZE ? m->next-LOG_SIZE : 0;
}

// Wrap long messages, indent continuations and keep scroll positions keyed
// to absolute event numbers. New entries never move the reader's anchor.
static int entry(const Entry *e, int y, int last)
{
    static const int colors[] = { ACCENT, GREEN, NORMAL, AMBER, RED, PURPLE };
    int lines = 0, width = COLS-22;
    const char *p = e->text;
    do {
        int n = (int)strlen(p);
        if (n > width) {
            n = width;
            while (n && p[n] != ' ') --n;
            if (!n) n = width;
        }
        if (y >= 0 && y + lines < last) {
            if (!lines) {
                label(y, 1, 8, MUTED, false, "%s", e->time);
                label(y, 11, 9, colors[e->kind], true, "%s", e->label);
            }
            label(y+lines, 21, n, e->kind == SYS ? MUTED : NORMAL, false, "%s", p);
        }
        ++lines;
        p += n;
        while (*p == ' ') ++p;
    } while (*p);
    return lines;
}

static void log_view(const Monitor *m, int y)
{
    ui.log_rows = LINES-y-2;
    uint64_t start = m->next;
    int free_rows = ui.log_rows;
    while (start > oldest(m)) {
        int size = entry(&m->history[(start-1)%LOG_SIZE], -1, 0);
        if (size > free_rows && start < m->next) break;
        --start;
        free_rows -= size;
        if (free_rows <= 0) break;
    }
    ui.live_top = start;
    if (!ui.hold || ui.top > start) ui.top = start;
    if (ui.top < oldest(m)) ui.top = oldest(m);
    strip(y);
    label(y, 0, 9, ui.nodes ? STRIP : BADGE, true, " EVENTS ");
    label(y, 9, COLS-25, STRIP, false, "%" PRIu64 "  /  CEIL %+.1f dBFS%s", m->next,
          m->ceiling, m->file ? "  /  LOG FILE" : "");
    label(y, COLS-11, 11, ui.hold ? BADGE : STRIP, true, "%s", ui.hold ? "   HOLD    " : "   FOLLOW  ");
    ++y;
    for (uint64_t id = ui.top; id < m->next && y < LINES-1; ++id)
        y += entry(&m->history[id%LOG_SIZE], y, LINES-1);
}

static void help(void)
{
    const char *lines[] = {
        "TX-MON   /   Keys and measurements",
        "Up / Down or j / k     Scroll the selected pane",
        "PgUp / PgDn            Move by a page",
        "Home / End or g / G    Oldest / follow live events",
        "Space                  Hold or follow the event log",
        "Tab                    Switch between events and nodes",
        "q                      Quit     ? or Esc   Close help",
        "",
        "Meters show fast RMS and peak with a 1 s peak mark.",
        "AVG   Energy average across this node's received audio",
        "RMS   Current or last PTT's RMS, including silence",
        "PEAK  Highest decoded sample level in that PTT",
        "CEIL  20 ms frames reaching the warning ceiling",
        "CLIP  Samples at or above -0.21 dBFS across all PTTs",
        "N/V   PTTs with audio but no speech detected",
        "PART  Interrupted or missing audio. EMPTY  No audio.",
    };
    int n = (int)(sizeof lines / sizeof *lines);
    int top = max(0, (LINES-n)/2), left = max(1, (COLS-58)/2);
    for (int i = 0; i < n && i+top < LINES; ++i)
        label(top+i, left, COLS-left, i ? NORMAL : ACCENT, !i, "%s", lines[i]);
}

void ui_draw(const Monitor *m, const char *name, uint64_t now)
{
    erase();
    if (ui.help) help();
    else if (COLS < 62 || LINES < 14) {
        label(0, 0, COLS, AMBER, true, "TX-MON  TG %u", m->tg);
        label(1, 0, COLS, NORMAL, false, "Resize to at least 62 x 14.  q quit");
    } else {
        strip(0);
        label(0, 0, 9, BADGE, true, " TX-MON ");
        label(0, 10, COLS >= 78 ? COLS/2-11 : COLS-31, STRIP, true, "TG %u  /  %s", m->tg, m->pattern);
        if (COLS >= 78) label(0, COLS/2, COLS/2-22, STRIP, false, "%s", !strcmp(name, "DEMO") ? "Local Opus" : name);
        time_t t = time(NULL);
        char clock[10];
        strftime(clock, sizeof clock, "%T", localtime(&t));
        const char *status = !strcmp(name, "DEMO") ? "DEMO" : m->connected ? "ONLINE" : "OFFLINE";
        label(0, COLS-20, 20, STRIP, true, "%-9s %s", status, clock);
        meters(m, now);
        ui.node_rows = min(max(1, (LINES-10)*2/5), max(1, m->count));
        ui.node_offset = min(ui.node_offset, max(0, m->count-ui.node_rows));
        table(m, 5, now);
        log_view(m, 7+ui.node_rows);
        strip(LINES-1);
        label(LINES-1, 1, COLS-2, STRIP, true, "%s",
              COLS >= 77 ? "Up/Dn scroll  PgUp/PgDn  Home/End  Space hold  Tab pane  ? help  q quit" :
                           "j/k scroll  End live  Space hold  Tab pane  ? help  q quit");
    }
    refresh();
}

bool ui_input(const Monitor *m)
{
    int key;
    while ((key = getch()) != ERR) {
        if (key == 'q' || key == 'Q') return false;
        if (key == '?' || key == 27) { ui.help = !ui.help && key == '?'; continue; }
        if (ui.help) continue;
        if (key == '\t') { ui.nodes = !ui.nodes; continue; }
        if (key == ' ') { ui.hold = !ui.hold; continue; }
        int page = max(1, (ui.nodes ? ui.node_rows : ui.log_rows)-1);
        int delta = 0;
        switch (key) {
        case KEY_UP: case 'k': delta = -1; break;
        case KEY_DOWN: case 'j': delta = 1; break;
        case KEY_PPAGE: delta = -page; break;
        case KEY_NPAGE: delta = page; break;
        case KEY_HOME: case 'g': delta = -LOG_SIZE; break;
        case KEY_END: case 'G': delta = LOG_SIZE; break;
        case KEY_RESIZE: clearok(stdscr, true); continue;
        default: continue;
        }
        if (ui.nodes) {
            ui.node_offset = max(0, min(m->count-ui.node_rows, ui.node_offset+delta));
        } else if (delta < 0) {
            ui.hold = true;
            uint64_t floor = oldest(m);
            ui.top = ui.top > floor+(unsigned)-delta ? ui.top-(unsigned)-delta : floor;
        } else {
            ui.top += delta;
            if (ui.top >= ui.live_top) ui.hold = false;
        }
    }
    return true;
}
