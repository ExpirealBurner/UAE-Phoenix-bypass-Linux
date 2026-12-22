/*
 * drover.c - Linux port of Discord Drover's network core, as an LD_PRELOAD
 * shared object, targeting the native "Discord Phoenix" client.
 *
 * What it does, mapped from the original Windows DLL:
 *
 *   1. TCP: intercepts connect() on stream sockets and, if a proxy is
 *      configured, transparently redirects the connection through a
 *      SOCKS5 or HTTP CONNECT proxy *before* returning control to the
 *      caller. Unlike the Windows version (which has to fake registry
 *      proxy settings and then rewrite the app's own CONNECT request),
 *      on Linux we just hijack connect() directly, so the app never
 *      needs to know a proxy exists at all.
 *
 *   2. UDP voice bypass: intercepts send()/sendto() and, the first time
 *      it sees Discord's 74-byte IP-discovery packet (header bytes
 *      00 01 00 46) on a socket, replays an optional decoy payload
 *      (drover-packet.bin) plus two single-byte packets before letting
 *      the real packet through - exactly mirroring DoUdpDiscovery() in
 *      the original drover.dpr. This is what helps dodge UDP/voice
 *      blocking; it works with or without a TCP proxy configured.
 *
 * Build:  make            (see Makefile)
 * Use:    LD_PRELOAD=/path/to/drover.so ./phoenix-executable
 *         (the launch-drover.sh script in this repo does this for you)
 *
 * Config: ~/.config/drover/drover.ini, same [drover] proxy= key as the
 *         Windows .ini, or env vars DROVER_PROXY / DROVER_PACKET.
 *
 * Caveats (read before relying on this):
 *   - The destination IP is whatever the app already resolved, so DNS
 *     itself is not proxied/hidden - only the TCP connect is. If that
 *     matters to you, resolve via a proxied DNS yourself (e.g. point
 *     /etc/resolv.conf or systemd-resolved at a resolver reachable
 *     through your network path) or use a VPN instead for that leg.
 *   - If a non-blocking socket's connect() handshake is slow, the
 *     calling thread blocks for the duration of the proxy handshake
 *     (same trade-off proxychains/proxychains-ng make). In practice
 *     this is a handful of packets and is unnoticeable.
 *   - UDP is never sent through the TCP proxy (same as the Windows
 *     "Direct mode"): only the decoy-packet trick is applied to it.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

/* ---------------------------------------------------------------- config */

typedef struct {
    int specified;
    int is_socks5;   /* else HTTP CONNECT */
    char host[256];
    int port;
    int has_auth;
    char login[256];
    char password[256];
} proxy_cfg_t;

static proxy_cfg_t g_proxy;
static char g_packet_path[4096];
static int g_debug;

/* See throttle_acquire()/throttle_release() below for what this gates. */
#define DEFAULT_MAX_CONCURRENT_CONNECTS 3
static int g_max_concurrent_connects = DEFAULT_MAX_CONCURRENT_CONNECTS;

static void dbg(const char *fmt, ...) {
    if (!g_debug) return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[drover] ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

/* Minimal parser for proxy = [scheme://][login:password@]host:port */
static void parse_proxy_url(const char *url, proxy_cfg_t *out) {
    memset(out, 0, sizeof(*out));
    if (!url || !*url) return;

    const char *p = url;
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) return;

    const char *scheme_end = strstr(p, "://");
    char scheme[32] = "http";
    if (scheme_end) {
        size_t n = (size_t)(scheme_end - p);
        if (n >= sizeof(scheme)) n = sizeof(scheme) - 1;
        memcpy(scheme, p, n);
        scheme[n] = 0;
        p = scheme_end + 3;
    }
    for (char *c = scheme; *c; c++) *c = (char)tolower((unsigned char)*c);

    /* optional login:password@ (greedy up to the LAST '@', matching the
     * Windows regex, so passwords containing '@' still work) */
    const char *at = strrchr(p, '@');
    if (at) {
        const char *colon = memchr(p, ':', (size_t)(at - p));
        if (colon) {
            size_t ulen = (size_t)(colon - p);
            size_t plen = (size_t)(at - colon - 1);
            if (ulen < sizeof(out->login)) {
                memcpy(out->login, p, ulen);
                out->login[ulen] = 0;
            }
            if (plen < sizeof(out->password)) {
                memcpy(out->password, colon + 1, plen);
                out->password[plen] = 0;
            }
            out->has_auth = out->login[0] && out->password[0];
        }
        p = at + 1;
    }

    const char *colon = strrchr(p, ':');
    if (!colon) return;
    size_t hlen = (size_t)(colon - p);
    if (hlen == 0 || hlen >= sizeof(out->host)) return;
    memcpy(out->host, p, hlen);
    out->host[hlen] = 0;

    out->port = atoi(colon + 1);
    if (out->port <= 0 || out->port > 65535) return;

    out->is_socks5 = (strcmp(scheme, "socks5") == 0);
    out->specified = 1;
}

static void trim(char *s) {
    char *start = s;
    while (*start == ' ' || *start == '\t') start++;
    size_t n = strlen(start);
    while (n > 0 && (start[n - 1] == ' ' || start[n - 1] == '\t' ||
                      start[n - 1] == '\r' || start[n - 1] == '\n')) {
        start[--n] = 0;
    }
    if (start != s) memmove(s, start, n + 1);
}

static void load_ini(const char *path, char *proxy_out, size_t proxy_sz,
                     char *packet_out, size_t packet_sz) {
    FILE *f = fopen(path, "r");
    if (!f) return;

    char line[2048];
    int in_drover_section = 0;
    while (fgets(line, sizeof(line), f)) {
        char *l = line;
        trim(l);
        if (!*l || *l == ';' || *l == '#') continue;
        if (*l == '[') {
            in_drover_section = (strncasecmp(l, "[drover]", 8) == 0);
            continue;
        }
        if (!in_drover_section) continue;

        char *eq = strchr(l, '=');
        if (!eq) continue;
        *eq = 0;
        char *key = l;
        char *val = eq + 1;
        trim(key);
        trim(val);

        if (strcasecmp(key, "proxy") == 0 && proxy_out) {
            snprintf(proxy_out, proxy_sz, "%s", val);
        } else if (strcasecmp(key, "packet") == 0 && packet_out) {
            snprintf(packet_out, packet_sz, "%s", val);
        }
    }
    fclose(f);
}

static void init_config(void) {
    char proxy_str[1024] = {0};
    char packet_str[4096] = {0};

    const char *home = getenv("HOME");
    char default_ini[4096];
    const char *xdg = getenv("XDG_CONFIG_HOME");
    if (xdg && *xdg) {
        snprintf(default_ini, sizeof(default_ini), "%s/drover/drover.ini", xdg);
    } else if (home) {
        snprintf(default_ini, sizeof(default_ini), "%s/.config/drover/drover.ini", home);
    } else {
        default_ini[0] = 0;
    }

    const char *ini_path = getenv("DROVER_CONFIG");
    if (!ini_path || !*ini_path) ini_path = default_ini;
    if (ini_path && *ini_path) load_ini(ini_path, proxy_str, sizeof(proxy_str), packet_str, sizeof(packet_str));

    const char *env_proxy = getenv("DROVER_PROXY");
    if (env_proxy && *env_proxy) snprintf(proxy_str, sizeof(proxy_str), "%s", env_proxy);

    const char *env_packet = getenv("DROVER_PACKET");
    if (env_packet && *env_packet) snprintf(packet_str, sizeof(packet_str), "%s", env_packet);

    parse_proxy_url(proxy_str, &g_proxy);

    if (packet_str[0]) {
        snprintf(g_packet_path, sizeof(g_packet_path), "%s", packet_str);
    } else if (home) {
        snprintf(g_packet_path, sizeof(g_packet_path), "%s/.config/drover/drover-packet.bin", home);
    }

    g_debug = getenv("DROVER_DEBUG") != NULL;

    const char *env_max_conn = getenv("DROVER_MAX_CONCURRENT_CONNECTS");
    if (env_max_conn && *env_max_conn) {
        int v = atoi(env_max_conn);
        if (v > 0) g_max_concurrent_connects = v;
    }

    if (g_proxy.specified) {
        dbg("proxy configured: %s %s:%d (auth=%d)",
            g_proxy.is_socks5 ? "socks5" : "http", g_proxy.host, g_proxy.port, g_proxy.has_auth);
    } else {
        dbg("no proxy configured (TCP passthrough; UDP decoy still active)");
    }
    dbg("max concurrent connect() attempts: %d", g_max_concurrent_connects);
}

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static void ensure_init(void) { pthread_once(&g_once, init_config); }

/* ------------------------------------------------------------- real fns */

typedef int (*connect_fn_t)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*send_fn_t)(int, const void *, size_t, int);
typedef ssize_t (*sendto_fn_t)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef int (*close_fn_t)(int);

static connect_fn_t real_connect;
static send_fn_t real_send;
static sendto_fn_t real_sendto;
static close_fn_t real_close;

static void ensure_real_fns(void) {
    if (!real_connect) real_connect = (connect_fn_t)dlsym(RTLD_NEXT, "connect");
    if (!real_send) real_send = (send_fn_t)dlsym(RTLD_NEXT, "send");
    if (!real_sendto) real_sendto = (sendto_fn_t)dlsym(RTLD_NEXT, "sendto");
    if (!real_close) real_close = (close_fn_t)dlsym(RTLD_NEXT, "close");
}

/* ------------------------------------------------ per-fd udp tracking */

#define MAX_TRACKED 4096
typedef struct {
    int fd;
    int in_use;
    int udp_discovery_done;
    time_t created_at;
} tracked_fd_t;

static tracked_fd_t g_tracked[MAX_TRACKED];
static pthread_mutex_t g_track_lock = PTHREAD_MUTEX_INITIALIZER;

static void track_gc_locked(void) {
    time_t now = time(NULL);
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_tracked[i].in_use && now - g_tracked[i].created_at > 600) {
            g_tracked[i].in_use = 0;
        }
    }
}

static tracked_fd_t *track_find_or_create_locked(int fd) {
    int free_slot = -1;
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_tracked[i].in_use && g_tracked[i].fd == fd) return &g_tracked[i];
        if (free_slot < 0 && !g_tracked[i].in_use) free_slot = i;
    }
    if (free_slot < 0) return NULL;
    g_tracked[free_slot].fd = fd;
    g_tracked[free_slot].in_use = 1;
    g_tracked[free_slot].udp_discovery_done = 0;
    g_tracked[free_slot].created_at = time(NULL);
    return &g_tracked[free_slot];
}

/* Returns 1 the first time this fd sees a discovery packet, 0 otherwise. */
static int mark_udp_discovery_once(int fd) {
    pthread_mutex_lock(&g_track_lock);
    track_gc_locked();
    tracked_fd_t *t = track_find_or_create_locked(fd);
    int first = 0;
    if (t && !t->udp_discovery_done) {
        t->udp_discovery_done = 1;
        first = 1;
    }
    pthread_mutex_unlock(&g_track_lock);
    return first;
}

static void untrack_fd(int fd) {
    pthread_mutex_lock(&g_track_lock);
    for (int i = 0; i < MAX_TRACKED; i++) {
        if (g_tracked[i].in_use && g_tracked[i].fd == fd) g_tracked[i].in_use = 0;
    }
    pthread_mutex_unlock(&g_track_lock);
}

/* ------------------------------------------------------- proxy handshake */

static int write_all(int fd, const void *buf, size_t len) {
    const char *p = buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = write(fd, p + sent, len - sent);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static int read_exact(int fd, void *buf, size_t len) {
    char *p = buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, p + got, len - got);
        if (n > 0) { got += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        return -1; /* EOF or error */
    }
    return 0;
}

static int b64_encode(const char *in, char *out, size_t out_sz) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t len = strlen(in);
    size_t needed = ((len + 2) / 3) * 4 + 1;
    if (needed > out_sz) return -1;

    size_t oi = 0;
    for (size_t i = 0; i < len; i += 3) {
        unsigned v = (unsigned char)in[i] << 16;
        if (i + 1 < len) v |= (unsigned char)in[i + 1] << 8;
        if (i + 2 < len) v |= (unsigned char)in[i + 2];
        out[oi++] = tbl[(v >> 18) & 0x3F];
        out[oi++] = tbl[(v >> 12) & 0x3F];
        out[oi++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=';
        out[oi++] = (i + 2 < len) ? tbl[v & 0x3F] : '=';
    }
    out[oi] = 0;
    return 0;
}

static int do_socks5_handshake(int fd, const struct sockaddr *target, socklen_t target_len) {
    (void)target_len;
    unsigned char greeting[3] = {0x05, 0x01, 0x00};
    if (write_all(fd, greeting, sizeof(greeting)) != 0) return -1;

    unsigned char reply[2];
    if (read_exact(fd, reply, 2) != 0) return -1;
    if (reply[0] != 0x05 || reply[1] != 0x00) { errno = ECONNREFUSED; return -1; }

    unsigned char req[22];
    size_t req_len = 0;
    req[req_len++] = 0x05;
    req[req_len++] = 0x01; /* CONNECT */
    req[req_len++] = 0x00; /* reserved */

    unsigned short port;
    if (target->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)target;
        req[req_len++] = 0x01; /* IPv4 */
        memcpy(&req[req_len], &sin->sin_addr, 4);
        req_len += 4;
        port = sin->sin_port;
    } else if (target->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)target;
        req[req_len++] = 0x04; /* IPv6 */
        memcpy(&req[req_len], &sin6->sin6_addr, 16);
        req_len += 16;
        port = sin6->sin6_port;
    } else {
        errno = EAFNOSUPPORT;
        return -1;
    }
    memcpy(&req[req_len], &port, 2);
    req_len += 2;

    if (write_all(fd, req, req_len) != 0) return -1;

    unsigned char head[4];
    if (read_exact(fd, head, 4) != 0) return -1;
    if (head[1] != 0x00) { errno = ECONNREFUSED; return -1; }

    size_t remaining;
    switch (head[3]) {
        case 0x01: remaining = 4 + 2; break;  /* IPv4 + port */
        case 0x04: remaining = 16 + 2; break; /* IPv6 + port */
        case 0x03: {
            unsigned char dlen;
            if (read_exact(fd, &dlen, 1) != 0) return -1;
            remaining = dlen + 2;
            break;
        }
        default: errno = ECONNREFUSED; return -1;
    }
    unsigned char tail[262];
    if (read_exact(fd, tail, remaining) != 0) return -1;
    return 0;
}

static int do_http_connect_handshake(int fd, const struct sockaddr *target) {
    char host[INET6_ADDRSTRLEN];
    unsigned short port;
    if (target->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)target;
        inet_ntop(AF_INET, &sin->sin_addr, host, sizeof(host));
        port = ntohs(sin->sin_port);
    } else if (target->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)target;
        inet_ntop(AF_INET6, &sin6->sin6_addr, host, sizeof(host));
        port = ntohs(sin6->sin6_port);
    } else {
        errno = EAFNOSUPPORT;
        return -1;
    }

    char auth_header[800] = "";
    if (g_proxy.has_auth) {
        char userpass[520];
        snprintf(userpass, sizeof(userpass), "%s:%s", g_proxy.login, g_proxy.password);
        char b64[700];
        if (b64_encode(userpass, b64, sizeof(b64)) == 0) {
            snprintf(auth_header, sizeof(auth_header), "Proxy-Authorization: Basic %s\r\n", b64);
        }
    }

    char req[1600];
    int n = snprintf(req, sizeof(req),
                      "CONNECT %s:%u HTTP/1.1\r\n"
                      "Host: %s:%u\r\n"
                      "%s"
                      "\r\n",
                      host, port, host, port, auth_header);
    if (n < 0 || (size_t)n >= sizeof(req)) return -1;
    if (write_all(fd, req, (size_t)n) != 0) return -1;

    /* Read headers until \r\n\r\n, byte at a time (handshake is small/rare). */
    char resp[4096];
    size_t got = 0;
    while (got < sizeof(resp) - 1) {
        ssize_t r = read(fd, resp + got, 1);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        got += (size_t)r;
        if (got >= 4 && memcmp(resp + got - 4, "\r\n\r\n", 4) == 0) break;
    }
    resp[got] = 0;

    int code = 0;
    if (sscanf(resp, "HTTP/%*d.%*d %d", &code) != 1 || code < 200 || code >= 300) {
        errno = ECONNREFUSED;
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------ connect throttle */

/* Phoenix fires a dozen+ parallel raw TCP connect()s at once (Cloudflare's
 * happy-eyeballs-style racing). On some networks that burst alone trips a
 * connection-rate heuristic and gets refused outright, even though a single
 * polite connection to the same IP succeeds fine. Chromium/Electron's
 * connection pool naturally paces this; we impose the same pacing here so
 * no proxy is needed just to dodge a rate limit. This gates every real
 * connect() attempt below (both the direct and the proxied path) - only the
 * in-flight connect() syscall itself holds a slot; it's released the moment
 * that call returns, success or failure, so it limits concurrency without
 * capping total connections or holding slots for the life of the socket. */

static int g_inflight_connects;
static pthread_mutex_t g_connect_throttle_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_connect_throttle_cond = PTHREAD_COND_INITIALIZER;

static void throttle_acquire(void) {
    pthread_mutex_lock(&g_connect_throttle_lock);
    while (g_inflight_connects >= g_max_concurrent_connects) {
        pthread_cond_wait(&g_connect_throttle_cond, &g_connect_throttle_lock);
    }
    g_inflight_connects++;
    pthread_mutex_unlock(&g_connect_throttle_lock);
}

static void throttle_release(void) {
    pthread_mutex_lock(&g_connect_throttle_lock);
    g_inflight_connects--;
    pthread_cond_signal(&g_connect_throttle_cond);
    pthread_mutex_unlock(&g_connect_throttle_lock);
}

static int throttled_connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    throttle_acquire();
    int rc = real_connect(fd, addr, addrlen);
    throttle_release();
    return rc;
}

/* --------------------------------------------------------------- hooks */

static void format_sockaddr(const struct sockaddr *addr, char *out, size_t out_sz) {
    if (!addr) { snprintf(out, out_sz, "(null)"); return; }
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip));
        snprintf(out, out_sz, "%s:%u", ip, ntohs(sin->sin_port));
    } else if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        char ip[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip));
        snprintf(out, out_sz, "[%s]:%u", ip, ntohs(sin6->sin6_port));
    } else {
        snprintf(out, out_sz, "(af=%d)", addr->sa_family);
    }
}

int connect(int fd, const struct sockaddr *addr, socklen_t addrlen) {
    ensure_init();
    ensure_real_fns();

    int is_stream = 0;
    if (addr && (addr->sa_family == AF_INET || addr->sa_family == AF_INET6)) {
        int sock_type = 0;
        socklen_t tlen = sizeof(sock_type);
        is_stream = getsockopt(fd, SOL_SOCKET, SO_TYPE, &sock_type, &tlen) == 0 &&
                    sock_type == SOCK_STREAM;
    }

    char dest[128];
    if (is_stream) {
        format_sockaddr(addr, dest, sizeof(dest));
        dbg("connect() attempt: fd=%d dest=%s", fd, dest);
    }

    if (!is_stream || !g_proxy.specified) {
        int rc = is_stream ? throttled_connect(fd, addr, addrlen)
                            : real_connect(fd, addr, addrlen);
        if (rc != 0 && is_stream) {
            dbg("direct connect() to %s failed: %s (errno=%d)", dest, strerror(errno), errno);
        }
        return rc;
    }

    /* Never proxy the connection we are about to open *to the proxy itself*
     * or to loopback - avoids surprises if something else on the box also
     * dials out locally while Phoenix is running under this preload. */
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        if ((ntohl(sin->sin_addr.s_addr) >> 24) == 127) return throttled_connect(fd, addr, addrlen);
    }

    struct sockaddr_storage proxy_addr;
    memset(&proxy_addr, 0, sizeof(proxy_addr));
    socklen_t proxy_len;
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", g_proxy.port);
    if (getaddrinfo(g_proxy.host, port_str, &hints, &res) != 0 || !res) {
        dbg("failed to resolve proxy host %s", g_proxy.host);
        errno = EHOSTUNREACH;
        return -1;
    }
    memcpy(&proxy_addr, res->ai_addr, res->ai_addrlen);
    proxy_len = res->ai_addrlen;
    freeaddrinfo(res);

    /* Handshake synchronously regardless of O_NONBLOCK - see file header. */
    int flags = fcntl(fd, F_GETFL, 0);
    int was_nonblocking = flags >= 0 && (flags & O_NONBLOCK);
    if (was_nonblocking) fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);

    int rc = throttled_connect(fd, (struct sockaddr *)&proxy_addr, proxy_len);
    if (rc != 0) {
        dbg("connect to proxy failed: %s", strerror(errno));
        if (was_nonblocking) fcntl(fd, F_SETFL, flags);
        return rc;
    }

    int hs_rc = g_proxy.is_socks5 ? do_socks5_handshake(fd, addr, addrlen)
                                   : do_http_connect_handshake(fd, addr);

    if (was_nonblocking) fcntl(fd, F_SETFL, flags);

    if (hs_rc != 0) {
        dbg("proxy handshake failed: %s", strerror(errno));
        return -1;
    }

    dbg("proxied connection established via %s", g_proxy.host);
    return 0;
}

/* Discord's voice IP-discovery request: 4-byte header 00 01 00 46 followed
 * by a 70-byte body, 74 bytes total. See DoUdpDiscovery() upstream. */
static void maybe_do_udp_discovery(int fd, const void *buf, size_t len,
                                    const struct sockaddr *dest, socklen_t dest_len) {
    static const unsigned char magic[4] = {0x00, 0x01, 0x00, 0x46};
    if (len != 74 || !buf || memcmp(buf, magic, 4) != 0) return;
    if (!mark_udp_discovery_once(fd)) return;

    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    const struct sockaddr *to = dest;
    socklen_t to_len = dest_len;
    if (!to) {
        if (getpeername(fd, (struct sockaddr *)&peer, &peer_len) != 0) return;
        to = (struct sockaddr *)&peer;
        to_len = peer_len;
    }

    dbg("udp voice discovery seen on fd %d, sending decoy packets", fd);

    if (g_packet_path[0]) {
        FILE *f = fopen(g_packet_path, "rb");
        if (f) {
            unsigned char data[4096];
            size_t n = fread(data, 1, sizeof(data), f);
            fclose(f);
            if (n > 0) real_sendto(fd, data, n, 0, to, to_len);
        }
    }

    unsigned char b0 = 0x00, b1 = 0x01;
    real_sendto(fd, &b0, 1, 0, to, to_len);
    real_sendto(fd, &b1, 1, 0, to, to_len);

    struct timespec ts = {0, 50 * 1000 * 1000}; /* 50ms, matches upstream Sleep(50) */
    nanosleep(&ts, NULL);
}

ssize_t sendto(int fd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest_addr, socklen_t addrlen) {
    ensure_init();
    ensure_real_fns();
    if (dest_addr) maybe_do_udp_discovery(fd, buf, len, dest_addr, addrlen);
    return real_sendto(fd, buf, len, flags, dest_addr, addrlen);
}

ssize_t send(int fd, const void *buf, size_t len, int flags) {
    ensure_init();
    ensure_real_fns();
    maybe_do_udp_discovery(fd, buf, len, NULL, 0);
    return real_send(fd, buf, len, flags);
}

int close(int fd) {
    ensure_real_fns();
    untrack_fd(fd);
    return real_close(fd);
}
