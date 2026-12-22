// SPDX-License-Identifier: GPL-3.0-or-later
#include "monitor.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

static volatile sig_atomic_t interrupted;

static void catch_signal(int sig)
{
    interrupted = sig;
}

// Don't leave the terminal with echo disabled on Ctrl+C, EOF or suspension.
static bool read_line(const char *label, const char *current, bool secret, char *line, int size)
{
    bool hide = secret && isatty(STDIN_FILENO);
    struct termios saved;
    const int signals[] = { SIGINT, SIGQUIT, SIGTERM, SIGHUP, SIGTSTP };
    enum { NSIGNALS = sizeof signals / sizeof *signals };
    struct sigaction old[NSIGNALS];
    if (hide) {
        if (tcgetattr(STDIN_FILENO, &saved)) { perror("terminal"); return false; }
        struct termios mode = saved;
        mode.c_lflag &= ~(ECHO | ECHONL);
        struct sigaction act = { .sa_handler = catch_signal };
        sigemptyset(&act.sa_mask);
        interrupted = 0;
        for (int i = 0; i < NSIGNALS; ++i) sigaction(signals[i], &act, &old[i]);
        if (tcsetattr(STDIN_FILENO, TCSANOW, &mode)) {
            perror("terminal");
            for (int i = 0; i < NSIGNALS; ++i) sigaction(signals[i], &old[i], NULL);
            return false;
        }
    }
    printf("%s", label);
    if (*current) printf(" [%s]", secret ? "Enter to keep" : current);
    fputs(" > ", stdout);
    fflush(stdout);
    bool ok = !interrupted && fgets(line, size, stdin);
    if (hide) {
        if (tcsetattr(STDIN_FILENO, TCSANOW, &saved)) { perror("restore terminal"); ok = false; }
        for (int i = 0; i < NSIGNALS; ++i) sigaction(signals[i], &old[i], NULL);
        putchar('\n');
        if (interrupted) raise(interrupted);
    }
    if (!ok) {
        fputs("\nSetup cancelled. No settings saved.\n", stderr);
        return false;
    }
    return true;
}

static bool ask(const char *label, char *value, size_t cap, bool secret)
{
    for (;;) {
        char line[1024];
        if (!read_line(label, value, secret, line, sizeof line)) return false;
        if (!strchr(line, '\n') && !feof(stdin)) {
            int ch;
            do ch = getchar(); while (ch != '\n' && ch != EOF);
            puts("Input too long. Try again.");
            continue;
        }
        line[strcspn(line, "\r\n")] = 0;
        char *s = line;
        if (!secret) {
            while (isspace((unsigned char)*s)) ++s;
            char *end = s + strlen(s);
            while (end > s && isspace((unsigned char)end[-1])) *--end = 0;
        }
        if (strlen(s) >= cap) {
            printf("Use at most %zu characters.\n", cap-1);
            continue;
        }
        if (*s) strcpy(value, s);
        return true;
    }
}

static bool address(Config *c)
{
    char host[sizeof c->host + 12] = "";
    if (*c->domain) snprintf(host, sizeof host, "srv:%s", c->domain);
    else strcpy(host, c->host);
    for (;;) {
        if (!ask("Reflector host or IP (srv:domain for DNS SRV)", host, sizeof host, false)) return false;
        bool srv = !strncasecmp(host, "srv:", 4);
        char *name = host + (srv ? 4 : 0);
        char *colon = strchr(name, ':');
        bool valid = true;
        if (colon && colon == strrchr(name, ':')) {
            uint32_t port;
            *colon = 0;
            valid = number(colon+1, 65535, &port);
            if (valid) c->port = (uint16_t)port;
        } else if (colon) {
            struct in6_addr ip;
            valid = !srv && inet_pton(AF_INET6, name, &ip) == 1;
        }
        if (!valid || !*name || strlen(name) >= sizeof c->host || strpbrk(name, " \t/#@\"")) {
            puts("Enter a hostname or IP address without a URL or path.");
            *host = 0;
            continue;
        }
        if (srv) {
            if (strcmp(c->domain, name)) *c->host = 0;
            strcpy(c->domain, name);
        } else {
            *c->domain = 0;
            strcpy(c->host, name);
        }
        break;
    }
    for (;;) {
        char value[12];
        snprintf(value, sizeof value, "%u", c->port);
        if (!ask(*c->domain ? "Fallback port" : "Reflector port", value, sizeof value, false)) return false;
        uint32_t port;
        if (number(value, 65535, &port)) {
            c->port = (uint16_t)port;
            return true;
        }
        puts("Enter a port from 1 to 65535.");
    }
}

static bool details(Config *c, const Config *old)
{
    if (!address(c)) return false;
    for (;;) {
        if (!ask("Monitor callsign", c->call, sizeof c->call, false)) return false;
        if (normalize_call(c->call)) break;
        puts("Use letters, digits and hyphens for the callsign.");
        *c->call = 0;
    }
    bool same = c->port == old->port && !strcmp(c->host, old->host) &&
                !strcmp(c->domain, old->domain) && !strcmp(c->call, old->call);
    if (!same) {
        *c->key = 0;
        c->verify = true;
    }
    bool cert = false;
    for (;;) {
        char choice[24];
        strcpy(choice, old->legacy ? "legacy" : *old->key ? "password" : "cert");
        if (!ask("Login (1 cert, 2 password over TLS, 3 legacy v2 password)", choice, sizeof choice, false))
            return false;
        cert = !strcasecmp(choice, "cert") || !strcasecmp(choice, "certificate") || !strcmp(choice, "1");
        c->legacy = !strcasecmp(choice, "legacy") || !strcasecmp(choice, "v2") || !strcmp(choice, "3");
        if (cert || c->legacy || !strcasecmp(choice, "password") || !strcmp(choice, "2")) break;
        puts("Choose 1, 2 or 3.");
    }
    if (cert) *c->key = 0;
    else {
        if (c->legacy != old->legacy) *c->key = 0;
        do {
            if (!ask("Reflector password (hidden)", c->key, sizeof c->key, true)) return false;
            if (!*c->key) puts("A password is required for this login.");
        } while (!*c->key);
    }
    if (c->legacy) {
        *c->pki = *c->email = 0;
        return true;
    }
    for (;;) {
        if (!ask("Contact email for the certificate request (optional)", c->email, sizeof c->email, false))
            return false;
        char *at = strchr(c->email, '@');
        if (!*c->email || (at && at != c->email && at[1] && !strchr(at+1, '@') &&
                           !strpbrk(c->email, " \t,\""))) break;
        puts("Enter an email address or leave it blank.");
        *c->email = 0;
    }
    if ((!*c->pki || strcmp(c->call, old->call)) && !default_pki(c)) *c->pki = 0;
    do {
        if (!ask("PKI directory", c->pki, sizeof c->pki, false)) return false;
    } while (!*c->pki);
    return true;
}

static void setting(FILE *f, const char *key, const char *value)
{
    if (!*value) return;
    fprintf(f, "%s = \"", key);
    for (const char *p = value; *p; ++p) {
        if (*p == '"') fputc('"', f);
        fputc(*p, f);
    }
    fputs("\"\n", f);
}

static bool save_config(const Config *c, const char *path)
{
    char temp[PATH_MAX];
    if (snprintf(temp, sizeof temp, "%s.XXXXXX", path) >= (int)sizeof temp) {
        errno = ENAMETOOLONG;
        return false;
    }
    for (char *p = temp+1; *p; ++p) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(temp, 0700) && errno != EEXIST) return false;
        *p = '/';
    }
    int fd = mkstemp(temp);
    if (fd < 0) return false;
    FILE *f = fdopen(fd, "w");
    if (f) {
        fputs("[reflector]\n", f);
        setting(f, "host", c->host);
        setting(f, "domain", c->domain);
        fprintf(f, "port = %u\nprotocol = %d\n", c->port, c->legacy ? 2 : 3);
        setting(f, "callsign", c->call);
        setting(f, "auth_key", c->key);
        setting(f, "email", c->email);
        setting(f, "pki_dir", c->pki);
        fprintf(f, "verify_host = %s\n", c->verify ? "true" : "false");
        bool ok = !ferror(f) && fflush(f) == 0 && fsync(fd) == 0;
        if (!fclose(f) && ok && !rename(temp, path)) return true;
    } else close(fd);
    int err = errno;
    unlink(temp);
    errno = err;
    return false;
}

int setup_config(const char *path)
{
    Config old = { .port = 5300, .verify = true };
    struct stat st;
    bool exists = !lstat(path, &st);
    if (!exists && errno != ENOENT) { perror(path); return 1; }
    if (exists && !S_ISREG(st.st_mode)) {
        fprintf(stderr, "%s must be a regular file\n", path);
        return 1;
    }
    bool edit = exists && st.st_size > 0;
    if (edit && !load_config(&old, path)) return 1;
    Config c = old;
    printf("TX-MON  /  Reflector setup\n%s\nPress Enter to keep a value in brackets.\n\n", path);
    if (!details(&c, &old)) return 1;
    if (!edit || c.port != old.port || c.legacy != old.legacy || c.verify != old.verify ||
        strcmp(c.host, old.host) || strcmp(c.domain, old.domain) || strcmp(c.call, old.call) ||
        strcmp(c.key, old.key) || strcmp(c.email, old.email) || strcmp(c.pki, old.pki)) {
        if (edit) {
            char answer[8] = "no";
            if (!ask("Replace the existing settings? (yes/no)", answer, sizeof answer, false) ||
                (strcasecmp(answer, "yes") && strcasecmp(answer, "y"))) {
                puts("Existing settings kept.");
                return 1;
            }
        }
        if (!save_config(&c, path)) { perror(path); return 1; }
        printf("Saved %s\n", path);
    }
    if (*c.key) {
        puts("Password setup complete. The monitor will log in when you start it.");
        return 0;
    }
    printf("Checking certificate login for %s on %s. Ctrl+C stops waiting.\n",
           c.call, *c.domain ? c.domain : c.host);
    fflush(stdout);
    return enroll_certificate(&c);
}
