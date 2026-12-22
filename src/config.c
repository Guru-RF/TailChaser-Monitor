// SPDX-License-Identifier: GPL-3.0-or-later
#include "monitor.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static char *trim(char *s)
{
    while (isspace((unsigned char)*s)) ++s;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) --end;
    *end = 0;
    return s;
}

bool number(const char *s, uint32_t max, uint32_t *out)
{
    if (!isdigit((unsigned char)*s)) return false;
    char *end;
    errno = 0;
    unsigned long n = strtoul(s, &end, 10);
    if (*end || errno || n == 0 || n > max) return false;
    *out = (uint32_t)n;
    return true;
}

static bool set_string(char *dst, size_t cap, const char *s)
{
    if (strlen(s) >= cap) return false;
    strcpy(dst, s);
    return true;
}

bool normalize_call(char *call)
{
    if (!*call || strspn(call, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-") != strlen(call))
        return false;
    for (char *p = call; *p; ++p) *p = (char)toupper((unsigned char)*p);
    return true;
}

bool default_pki(Config *c)
{
    const char *home = getenv("HOME");
    if (!home || !*home) return false;
    int n = snprintf(c->pki, sizeof c->pki, "%s/.local/state/tx-mon/%s", home, c->call);
    return n > 0 && n < (int)sizeof c->pki;
}

static bool field(Config *c, const char *key, char *value)
{
#define IS(k) (!strcasecmp(key, k))
#define COPY(field) set_string(c->field, sizeof c->field, value)
    if (IS("host") || IS("reflector")) return COPY(host);
    if (IS("port")) {
        uint32_t port;
        if (!number(value, 65535, &port)) return false;
        c->port = (uint16_t)port;
        return true;
    }
    if (IS("domain")) return COPY(domain);
    if (IS("callsign")) return COPY(call);
    if (IS("email")) return COPY(email);
    if (IS("auth_key")) return COPY(key);
    if (IS("pki_dir")) return COPY(pki);
    if (IS("protocol")) {
        c->legacy = !strcmp(value, "2");
        return c->legacy || !strcmp(value, "3");
    }
    if (IS("verify_host")) {
        c->verify = !strcasecmp(value, "true");
        return c->verify || !strcasecmp(value, "false");
    }
    return false;
#undef IS
#undef COPY
}

bool load_config(Config *c, const char *path)
{
    *c = (Config){ .verify = true };
    FILE *in = fopen(path, "r");
    if (!in) { perror(path); return false; }
    char line[2048];
    int lineno = 0;
    bool started = false, ok = true;
    while (fgets(line, sizeof line, in)) {
        ++lineno;
        if (!strchr(line, '\n') && !feof(in)) { ok = false; break; }
        char *s = trim(line);
        if (!*s || *s == '#' || *s == ';') continue;
        if (!started && !strcasecmp(s, "[reflector]")) {
            started = true;
            continue;
        }
        started = true;
        char *eq = strchr(s, '=');
        if (!eq) { ok = false; break; }
        *eq = 0;
        char *value = trim(eq+1);
        if (*value == '"') {
            // A doubled quote inside a quoted value represents one literal quote.
            char *read = ++value, *write = value;
            while (*read && (*read != '"' || read[1] == '"')) {
                if (*read == '"') ++read;
                *write++ = *read++;
            }
            if (*read != '"' || (*trim(read+1) && *trim(read+1) != '#')) {
                ok = false;
                break;
            }
            *write = 0;
        } else {
            for (char *p = value; *p; ++p)
                if (*p == '#' && (p == value || isspace((unsigned char)p[-1]))) { *p = 0; break; }
            value = trim(value);
        }
        if (!field(c, trim(s), value)) { ok = false; break; }
    }
    if (ferror(in)) ok = false;
    fclose(in);
    if (!ok) {
        fprintf(stderr, "%s:%d: unknown setting, invalid value or line too long\n", path, lineno);
        return false;
    }
    if (!c->port) c->port = 5300;
    if (!*c->host && !*c->domain) {
        fprintf(stderr, "%s: set host or domain\n", path);
        return false;
    }
    if (*c->host && strchr(c->host, ':') == strrchr(c->host, ':')) {
        char *colon = strchr(c->host, ':');
        if (colon) {
            *colon = 0;
            if (!*c->host || !field(c, "port", colon+1)) {
                fprintf(stderr, "%s: invalid host:port\n", path);
                return false;
            }
        }
    }
    if (!normalize_call(c->call)) {
        fprintf(stderr, "%s: set callsign using letters, digits and hyphens\n", path);
        return false;
    }
    if (c->legacy && !*c->key) {
        fprintf(stderr, "%s: set auth_key for protocol 2\n", path);
        return false;
    }
    if (!*c->pki && !c->legacy && !default_pki(c)) {
        fprintf(stderr, "%s: set pki_dir\n", path);
        return false;
    }
    return true;
}
