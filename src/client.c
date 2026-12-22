// SPDX-License-Identifier: GPL-3.0-or-later
// Receive-only SvxReflector client. The only outgoing UDP message is a heartbeat.
#include "monitor.h"
#include "tc/log.h"
#include "tc/pki.h"
#include "tc/refcrypto.h"
#include "tc/refmsg.h"
#include "tc/srv.h"
#include "tc/tls.h"
#include "tc/util.h"

#include <errno.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <openssl/hmac.h>
#include <poll.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define MAX_FRAME (128 * 1024)

typedef struct {
    const Config *cfg;
    uint32_t tg;
    int tcp, udp;
    char host[256];
    tls_t *tls;
    refcrypto_t crypto;
    uint16_t id, seq;
    uint32_t high;
    bool seen, logged_in, got_cert, pending_cert;
    bool enroll, rejected;
    uint8_t input[MAX_FRAME + 4];
    size_t used;
} Link;

static int output = -1; // Setup runs in the foreground without a UI socket.

static void emit(const Event *ev)
{
    if (send(output, ev, sizeof *ev, MSG_NOSIGNAL) != sizeof *ev) _exit(0);
}

void client_message(const char *fmt, ...)
{
    Event ev = { .type = EV_INFO };
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(ev.text, sizeof ev.text, fmt, ap);
    va_end(ap);
    if (output >= 0) emit(&ev);
    else {
        for (char *p = ev.text; *p; ++p)
            if ((unsigned char)*p < 32 || *p == 127) *p = ' ';
        puts(ev.text);
        fflush(stdout);
    }
}

static bool connect_server(Link *l)
{
    const Config *c = l->cfg;
    srv_record_t targets[8] = {0};
    int count = *c->domain ? srv_resolve(c->domain, targets, 8) : 0;
    if (!count) {
        snprintf(targets[0].host, sizeof targets[0].host, "%s", *c->host ? c->host : c->domain);
        targets[0].port = c->port;
        count = 1;
    }
    for (int i = 0; i < count; ++i) {
        char port[8];
        snprintf(port, sizeof port, "%u", targets[i].port);
        struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *all;
        int rc = getaddrinfo(targets[i].host, port, &hints, &all);
        if (rc) {
            client_message("Cannot resolve %s (%s)", targets[i].host, gai_strerror(rc));
            continue;
        }
        for (struct addrinfo *p = all; p; p = p->ai_next) {
            int fd = socket(p->ai_family, SOCK_STREAM, 0);
            if (fd < 0) continue;
            struct timeval timeout = { .tv_sec = 6 };
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout);
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
            if (!connect(fd, p->ai_addr, p->ai_addrlen)) {
                int one = 1;
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                l->tcp = fd;
                memcpy(l->host, targets[i].host, sizeof l->host);
                break;
            }
            close(fd);
        }
        freeaddrinfo(all);
        if (l->tcp >= 0) return true;
        client_message("TCP connection failed to %s:%s", targets[i].host, port);
    }
    return false;
}

// All vector/string lengths are unsigned 16-bit. Only the outer frame uses 32 bits.
static bool send_frame(Link *l, uint16_t type, const void *body, size_t n)
{
    uint8_t buf[16384];
    if (n > sizeof buf - 6) return false;
    wr_be32(buf, (uint32_t)n + 2);
    wr_be16(buf + 4, type);
    if (n) memcpy(buf + 6, body, n);
    if (l->tls) return tls_write(l->tls, buf, (int)n+6) == (int)n+6;
    for (size_t off = 0; off < n + 6; ) {
        ssize_t w = send(l->tcp, buf + off, n + 6 - off, MSG_NOSIGNAL);
        if (w <= 0) return false;
        off += (size_t)w;
    }
    return true;
}

static size_t put_blob(uint8_t *p, const void *data, size_t n)
{
    wr_be16(p, (uint16_t)n);
    memcpy(p + 2, data, n);
    return n + 2;
}

static bool get_string(const uint8_t *p, size_t n, char *out, size_t cap)
{
    if (n < 2) return false;
    size_t len = rd_be16(p);
    if (len >= cap || len + 2 > n || memchr(p + 2, 0, len)) return false;
    memcpy(out, p + 2, len);
    out[len] = 0;
    return true;
}

static bool heartbeat(Link *l)
{
    uint8_t plain[6], packet[32];
    wr_be16(plain, RU_HEARTBEAT);
    if (l->cfg->legacy) {
        wr_be16(plain + 2, l->id);
        wr_be16(plain + 4, l->seq++);
        return send(l->udp, plain, 6, 0) == 6;
    }
    int n = refcrypto_encrypt(&l->crypto, plain, 2, packet, sizeof packet);
    return n > 0 && send(l->udp, packet, (size_t)n, 0) == n;
}

static bool select_tg(Link *l)
{
    // Use the TCP peer, including its resolved port, for connected UDP.
    struct sockaddr_storage addr = {0};
    socklen_t len = sizeof addr;
    if (getpeername(l->tcp, (struct sockaddr *)&addr, &len)) return false;
    l->udp = socket(addr.ss_family, SOCK_DGRAM, 0);
    if (l->udp < 0 || connect(l->udp, (struct sockaddr *)&addr, len) || !heartbeat(l)) {
        client_message("UDP setup failed (%s)", strerror(errno));
        return false;
    }
    uint8_t tg[4];
    wr_be32(tg, l->tg);
    if (!send_frame(l, RT_SELECT_TG, tg, sizeof tg)) return false;
    Event e = { .type = EV_UP };
    snprintf(e.text, sizeof e.text, "%s on TG %u / %s / Opus", l->cfg->call, l->tg,
             l->cfg->legacy ? "v2 plaintext" : "v3 TLS");
    emit(&e);
    return true;
}

static bool server_info(Link *l, const uint8_t *body, size_t n)
{
    if (n < 4 || l->logged_in) return false;
    if (l->enroll) {
        // ServerInfo confirms login. Leave before sending node info or selecting a TG.
        l->logged_in = !l->pending_cert && tls_has_client_cert(l->tls);
        return false;
    }
    l->id = rd_be16(body+2);
    // Skip the global roster. Membership in this TG is known only at talker start.
    if (n > 4) {
        if (n < 6) return false;
        size_t pos = 6;
        unsigned nodes = rd_be16(body+4);
        for (unsigned i = 0; i < nodes; ++i) {
            if (pos+2 > n) return false;
            pos += 2 + rd_be16(body+pos);
        }
        char codec[32];
        if (pos+2 > n || !rd_be16(body+pos) ||
            !get_string(body+pos+2, n-pos-2, codec, sizeof codec) || strcasecmp(codec, "OPUS")) {
            client_message("This reflector does not advertise Opus as its audio codec");
            return false;
        }
    }
    l->logged_in = true;
    l->pending_cert = false;
    if (l->cfg->legacy) return select_tg(l);
    uint8_t key[16], iv[6], msg[256];
    if (refcrypto_gen_tx(&l->crypto, l->id, iv, key)) return false;
    const char json[] = "{\"sw\":\"TailChaser Monitor\",\"swVer\":\"1\",\"qth\":[]}";
    size_t size = put_blob(msg, iv, sizeof iv);
    size += put_blob(msg+size, key, sizeof key);
    size += put_blob(msg+size, json, strlen(json));
    return send_frame(l, RT_NODE_INFO, msg, size);
}

static bool control(Link *l, uint16_t type, const uint8_t *body, size_t n)
{
    const Config *c = l->cfg;
    if (type == RT_ERROR) {
        char reason[512];
        l->rejected = true;
        if (get_string(body, n, reason, sizeof reason)) client_message("Reflector error: %s", reason);
        return false;
    }
    if (type == RT_HEARTBEAT) return true;
    if (!l->tls && !c->legacy) {
        switch (type) {
        case RT_CA_INFO:
            return send_frame(l, RT_CA_BUNDLE_REQUEST, NULL, 0);
        case RT_CA_BUNDLE_RESPONSE: {
            char pem[65536];
            if (!get_string(body, n, pem, sizeof pem) || !strstr(pem, "-----BEGIN CERTIFICATE-----")
                || pki_store_ca(c->pki, pem)) {
                client_message("Cannot read or store the reflector CA in %s", c->pki);
                l->rejected = true;
                return false;
            }
            return send_frame(l, RT_START_ENCRYPTION_REQUEST, NULL, 0);
        }
        case RT_START_ENCRYPTION: {
            const char *names[] = { l->host, c->domain, NULL };
            l->tls = tls_client_start(l->tcp, c->pki, c->call, names, c->verify);
            return l->tls != NULL;
        }
        case RT_PROTO_VER_DOWNGRADE:
            client_message("Reflector requested plaintext. Legacy v2 requires protocol = 2.");
            l->rejected = true;
            return false;
        default: return false;
        }
    }
    switch (type) {
    case RT_CLIENT_CSR_REQUEST: {
        char csr[8192];
        uint8_t msg[8194];
        if (!l->tls || pki_ensure_csr(c->pki, c->call, c->email, csr, sizeof csr)) {
            client_message("Cannot prepare the certificate request in %s", c->pki);
            l->rejected = true;
            return false;
        }
        if (!send_frame(l, RT_CLIENT_CSR, msg, put_blob(msg, csr, strlen(csr)))) return false;
        l->pending_cert = true;
        client_message("Certificate request sent for %s", c->call);
        return true;
    }
    case RT_CLIENT_CERT: {
        char pem[65536];
        if (!l->tls || !get_string(body, n, pem, sizeof pem)) return false;
        if (!*pem && l->pending_cert) return false; // no signed certificate yet
        if (!pki_cert_matches_key(c->pki, c->call, pem) || pki_store_cert(c->pki, c->call, pem)) {
            client_message("Cannot verify or save the client certificate");
            l->rejected = true;
            return false;
        }
        l->got_cert = true;
        client_message("Certificate received for %s", c->call);
        return false; // reconnect with new certificate
    }
    case RT_AUTH_CHALLENGE: {
        if (!*c->key && (l->pending_cert || !tls_has_client_cert(l->tls))) {
            if (!l->pending_cert) client_message("Reflector requested a password without requesting a certificate");
            else if (!l->enroll) client_message("Waiting for the sysop to sign %s's certificate", c->call);
            return false;
        }
        // Some certificate reflectors also request the callsign after mTLS.
        uint8_t digest[EVP_MAX_MD_SIZE] = {0}, msg[256];
        unsigned len = 20;
        if (n != 22 || rd_be16(body) != 20) return false;
        if (*c->key && !HMAC(EVP_sha1(), c->key, (int)strlen(c->key),
                             body+2, 20, digest, &len)) return false;
        size_t used = put_blob(msg, c->call, strlen(c->call));
        used += put_blob(msg+used, digest, len);
        return send_frame(l, RT_AUTH_RESPONSE, msg, used);
    }
    case RT_SERVER_INFO:
        return server_info(l, body, n);
    case RT_START_UDP_ENCRYPTION:
        if (!l->tls || !l->logged_in || l->udp >= 0 || n) return false;
        refcrypto_use_tx_for_rx(&l->crypto);
        return select_tg(l);
    case RT_TALKER_START:
    case RT_TALKER_STOP: {
        if (l->udp < 0 || n < 6 || rd_be32(body) != l->tg) return true;
        Event e = { .type = type == RT_TALKER_START ? EV_START : EV_STOP, .tg = l->tg };
        if (!get_string(body+4, n-4, e.text, CALL_LEN) || !*e.text) return false;
        for (const unsigned char *p = (const unsigned char *)e.text; *p; ++p)
            if (*p < 32 || *p > 126) return false;
        emit(&e);
        return true;
    }
    default: return true;
    }
}

// Read only as far as the current frame. The TLS upgrade must leave the
// following bytes on the socket. Partial reads never stall the UDP path.
static bool read_tcp(Link *l)
{
    size_t want = l->used < 4 ? 4 : 4 + (size_t)rd_be32(l->input);
    if (want > sizeof l->input || (l->used >= 4 && want < 6)) return false;
    uint8_t *p = l->input + l->used;
    int size = (int)(want - l->used);
    int n = l->tls ? tls_read(l->tls, p, size) : (int)recv(l->tcp, p, (size_t)size, 0);
    if (n == -2) return true;
    if (n <= 0) return false;
    l->used += (size_t)n;
    if (l->used == 4 && (rd_be32(l->input) < 2 || rd_be32(l->input) > MAX_FRAME)) return false;
    if (l->used < 6 || l->used < want) return true;
    l->used = 0;
    return control(l, rd_be16(l->input+4), l->input+6, want-6);
}

static bool read_udp(Link *l)
{
    uint8_t wire[4096], plain[4096];
    int n = (int)recv(l->udp, wire, sizeof wire, 0);
    if (n < 0) return errno == EINTR;
    uint32_t seq, delta;
    const uint8_t *body;
    int type;
    if (l->cfg->legacy) {
        if (n < 6 || (rd_be16(wire+2) && rd_be16(wire+2) != l->id)) return true;
        type = rd_be16(wire);
        seq = rd_be16(wire+4);
        delta = (uint16_t)(seq - l->high);
        if (l->seen && (!delta || delta >= 0x8000)) return true;
        body = wire+6;
        n -= 6;
    } else {
        if (n < 14) return true;
        seq = rd_be32(wire);
        if (l->seen && seq <= l->high) return true;
        n = refcrypto_decrypt(&l->crypto, wire, (size_t)n, plain, sizeof plain);
        if (n < 2) return true;
        delta = seq - l->high;
        type = rd_be16(plain);
        body = plain+2;
        n -= 2;
    }
    if (l->seen && delta > 1) emit(&(Event){ .type = EV_GAP, .lost = delta-1 });
    l->high = seq;
    l->seen = true;
    if (type == RU_FLUSH_SAMPLES) emit(&(Event){ .type = EV_FLUSH });
    if (type == RU_AUDIO) {
        Event e = { .type = EV_OPUS };
        if (n > 2 && rd_be16(body) == n-2 && n-2 <= (int)sizeof e.opus) {
            e.len = n-2;
            memcpy(e.opus, body+2, (size_t)e.len);
        }
        emit(&e);
    }
    return true;
}

static void session(Link *l)
{
    if (!connect_server(l)) return;
    uint8_t ver[4];
    wr_be16(ver, l->cfg->legacy ? 2 : 3);
    wr_be16(ver+2, 0);
    if (!send_frame(l, RT_PROTO_VER, ver, 4)) return;
    uint64_t last_tcp = mono_ms(), last_hb = last_tcp, began = last_tcp;
    for (;;) {
        struct pollfd fds[] = {{ l->tcp, POLLIN, 0 }, { l->udp, POLLIN, 0 }, { output, 0, 0 }};
        bool pending = l->tls && tls_pending(l->tls);
        int rc = poll(fds, 3, pending ? 0 : 250);
        if (rc < 0 || fds[2].revents) return;
        if (pending || fds[0].revents) {
            if (!read_tcp(l)) return;
            last_tcp = mono_ms();
        }
        if (l->udp >= 0 && fds[1].revents && !read_udp(l)) return;
        uint64_t now = mono_ms();
        if (now-last_tcp >= 35000 || (l->udp < 0 && now-began >= 45000)) {
            client_message("Reflector timed out");
            return;
        }
        if (now-last_hb >= 5000 && l->logged_in) {
            if (!send_frame(l, RT_HEARTBEAT, NULL, 0) || (l->udp >= 0 && !heartbeat(l))) return;
            last_hb = now;
        }
    }
}

static void attempt(Link *l)
{
    l->tcp = l->udp = -1;
    session(l);
    tls_free(l->tls);
    if (l->tcp >= 0) close(l->tcp);
    if (l->udp >= 0) close(l->udp);
}

int enroll_certificate(const Config *cfg)
{
    bool waiting = false;
    for (;;) {
        Link l = { .cfg = cfg, .enroll = true };
        attempt(&l);
        if (l.logged_in) {
            client_message("Certificate login verified for %s. Setup complete.", cfg->call);
            return 0;
        }
        if (l.rejected || (!waiting && !l.pending_cert && !l.got_cert)) {
            client_message("Certificate setup failed. Settings kept. Run --config to try again.");
            return 1;
        }
        if (l.got_cert) {
            client_message("Verifying login with the signed certificate...");
            waiting = false;
            sleep(1);
        } else {
            waiting = true;
            client_message("Waiting for sysop approval. Checking again in 30 seconds. Ctrl+C to stop.");
            sleep(30);
        }
    }
}

_Noreturn void receive_link(int fd, const Config *cfg, uint32_t tg)
{
    output = fd;
    int backoff = 2;
    for (;;) {
        Link l = { .cfg = cfg, .tg = tg };
        attempt(&l);
        if (l.logged_in) backoff = 2;
        int delay = l.got_cert ? 1 : l.pending_cert && !*cfg->key ? 30 : backoff;
        Event e = { .type = EV_DOWN };
        snprintf(e.text, sizeof e.text, "Reconnecting in %d s", delay);
        emit(&e);
        struct pollfd parent = { fd, 0, 0 };
        if (poll(&parent, 1, delay * 1000)) _exit(0);
        if (backoff < 16) backoff *= 2;
    }
}
