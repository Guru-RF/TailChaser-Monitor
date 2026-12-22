// SPDX-License-Identifier: GPL-3.0-or-later
#include "monitor.h"
#include "tc/util.h"

#include <errno.h>
#include <getopt.h>
#include <locale.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t stopping;
static Monitor monitor;

static void stop(int sig)
{
    (void)sig;
    stopping = 1;
}

static void usage(FILE *out)
{
    fprintf(out,
        "Usage: tx-mon --config [PATH]\n"
        "       tx-mon [options] <tg> [callsign-glob]\n"
        "  tx-mon 8 'ON0*'       Monitor matching talkers on TG 8\n"
        "  tx-mon 1745           Monitor every talker on TG 1745\n"
        "\n"
        "      --config [PATH]   Interactive setup and certificate enrollment\n"
        "  -c PATH               Monitor with a saved configuration file\n"
        "  -l, --log PATH        Append timestamped events and PTT summaries\n"
        "      --ceiling DB      Peak warning level in dBFS (-60 to 0, default -1)\n"
        "      --demo            Play synthetic traffic through the analyzer offline\n"
        "      --plain           Print the event stream without the TUI\n"
        "  -h, --help            Show help\n");
}

static const char *default_path(bool setup)
{
    static char path[4096];
    const char *dir = getenv("XDG_CONFIG_HOME"), *home = getenv("HOME");
    int n = 0;
    if (dir && *dir) n = snprintf(path, sizeof path, "%s/tx-mon.conf", dir);
    else if (home && *home) n = snprintf(path, sizeof path, "%s/.config/tx-mon.conf", home);
    if (n <= 0 || n >= (int)sizeof path) return setup ? NULL : "/etc/tx-mon.conf";
    if (setup) return path; // Never replace a system-wide file by default.
    if (*path && (!access(path, F_OK) || errno != ENOENT)) return path;
    return "/etc/tx-mon.conf";
}

static pid_t receiver(const Config *cfg, int *fd)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair)) return -1;
    pid_t pid = fork();
    if (!pid) {
        close(pair[0]);
        if (monitor.file) fclose(monitor.file);
        receive_link(pair[1], cfg, monitor.tg);
    }
    close(pair[1]);
    if (pid < 0) { close(pair[0]); return -1; }
    *fd = pair[0];
    return pid;
}

int main(int argc, char **argv)
{
    monitor.pattern = "*";
    monitor.ceiling = -1;
    enum { DEMO = 256, PLAIN, CEILING, CONFIG };
    const struct option options[] = {
        { "config", optional_argument, NULL, CONFIG }, { "log", required_argument, NULL, 'l' },
        { "help", no_argument, NULL, 'h' }, { "demo", no_argument, NULL, DEMO },
        { "plain", no_argument, NULL, PLAIN }, { "ceiling", required_argument, NULL, CEILING }, {0}
    };
    bool demo = false, setup = false, have_ceiling = false;
    const char *path = NULL, *log = NULL;
    int opt;
    while ((opt = getopt_long(argc, argv, "c:l:h", options, NULL)) != -1) {
        switch (opt) {
        case 'h': usage(stdout); return 0;
        case CONFIG:
            setup = true;
            if (optarg) path = optarg;
            break;
        case 'c': path = optarg; break;
        case 'l': log = optarg; break;
        case DEMO: demo = true; break;
        case PLAIN: monitor.plain = true; break;
        case CEILING: {
            have_ceiling = true;
            char *end;
            double v = strtod(optarg, &end);
            if (end == optarg || *end || !isfinite(v) || v < -60 || v > 0) {
                fputs("Ceiling must be between -60 and 0 dBFS\n", stderr);
                return 2;
            }
            monitor.ceiling = v;
            break;
        }
        default: usage(stderr); return 2;
        }
    }
    umask(0077);
    signal(SIGPIPE, SIG_IGN);
    // Keep the original "--config FILE TG [GLOB]" monitor invocation.
    if (setup && !path && optind < argc) path = argv[optind++];
    if (setup && optind == argc) {
        if (demo || monitor.plain || log || have_ceiling) { usage(stderr); return 2; }
        if (!path) path = default_path(true);
        if (!path || !*path) { fputs("Specify a file with --config PATH\n", stderr); return 2; }
        return setup_config(path);
    }
    if (optind >= argc || argc - optind > 2 || !number(argv[optind], UINT32_MAX, &monitor.tg)) {
        usage(stderr);
        return 2;
    }
    if (optind+1 < argc) monitor.pattern = argv[optind+1];
    if (!*monitor.pattern) { fputs("Empty callsign filter\n", stderr); return 2; }
    Config cfg = {0};
    if (!demo && !load_config(&cfg, path ? path : default_path(false))) {
        fputs("Run tx-mon --config to set up a login or try tx-mon --demo 8 'ON0*'\n", stderr);
        return 2;
    }
    if (!monitor.plain && (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO))) {
        fputs("Interactive terminal required. Use --plain for a text log.\n", stderr);
        return 2;
    }
    if (log && !(monitor.file = fopen(log, "a"))) { perror(log); return 1; }
    int fd = -1;
    pid_t child = demo ? 0 : receiver(&cfg, &fd);
    if (child < 0) { perror("receiver"); return 1; }
    setlocale(LC_CTYPE, "");
    if (!monitor.plain) ui_start();
    struct sigaction action = { .sa_handler = stop };
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
    sigaction(SIGHUP, &action, NULL);
    const char *name = demo ? "DEMO" : *cfg.domain ? cfg.domain : cfg.host;
    record(&monitor, SYS, "MONITOR", "%s  TG %u  filter %s  ceiling %.1f dBFS",
           name, monitor.tg, monitor.pattern, monitor.ceiling);
    uint64_t redraw = 0;
    int result = 0;
    while (!stopping) {
        uint64_t now = mono_ms();
        if (demo) demo_tick(&monitor, now);
        tick(&monitor, now);
        if (!monitor.plain && now >= redraw) {
            ui_draw(&monitor, name, now);
            redraw = now + 50;
        }
        struct pollfd fds[] = {{ fd, POLLIN, 0 }, { monitor.plain ? -1 : STDIN_FILENO, POLLIN, 0 }};
        int rc = poll(fds, 2, demo ? 10 : 40);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) { result = 1; break; }
        if (fd >= 0 && fds[0].revents) {
            Event e;
            if (recv(fd, &e, sizeof e, 0) != sizeof e) { result = 1; break; }
            handle(&monitor, &e, mono_ms());
        }
        if (monitor.plain && ferror(stdout)) break;
        if (!monitor.plain && ((fds[1].revents & (POLLERR | POLLHUP)) || !ui_input(&monitor))) break;
    }
    if (!monitor.plain) ui_close();
    if (child > 0) {
        close(fd);
        kill(child, SIGTERM);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    }
    demo_close();
    close_monitor(&monitor);
    if (result) fputs("Receiver stopped unexpectedly\n", stderr);
    return result;
}
