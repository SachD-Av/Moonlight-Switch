// wg-switch core: plain WireGuard tunnel (wg-nx) + embedded lwIP +
// 127.0.0.1 TCP/UDP proxy for Nintendo Switch homebrew. Built as libwgswitch.a.
//
// WGS_DEBUG_LOG: set to 1 for hot-path logging, 0 for release.
// WGS_VERBOSE: set to 1 for info logs (connect, proxy, KA), 0 to silence.
// Keep it 0 for release builds: several of these logs sit on the per-packet
// path, some while the lwIP mutex is held.
#define WGS_DEBUG_LOG 0
#define WGS_VERBOSE   0

#include <stdio.h>
#include <time.h>
static void nb_ts(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(stderr, "[%lld.%03ld] ", (long long)ts.tv_sec, ts.tv_nsec / 1000000);
}

#if WGS_DEBUG_LOG
#define WGS_LOG(...) do { nb_ts(); fprintf(stderr, __VA_ARGS__); } while(0)
#else
#define WGS_LOG(...) ((void)0)
#endif

#if WGS_VERBOSE
#define WGS_INFO(...) do { nb_ts(); fprintf(stderr, __VA_ARGS__); } while(0)
#else
#define WGS_INFO(...) ((void)0)
#endif

#include "wg_switch.h"
#include "wg_conf.h"
#include "wg_classify.h"
#include "wg_internal.h"
#include "wg_netif.h"
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/timeouts.h"
#include "lwip/ip4_addr.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <sys/select.h>
#include <unistd.h>
#include <errno.h>
#include <switch.h>
#include <switch/services/bsd.h>

// ─── Global state ─────────────────────────────────────────────

static WgTunnel      *g_tunnel = NULL;
static struct netif   g_netif;
static bool           g_ready = false;
static bool           g_netif_up = false;  // netif_add'ed, needs netif_remove on shutdown
static char           g_wg_endpoint[300] = {0};
static char           g_our_ip[48] = {0};
static Mutex          g_lwip_mutex;  // protects lwIP (NO_SYS=1 = not threadsafe)

static void nb_socks_reset(void);  // defined after g_socks below

// lwip_init() must run exactly once per process.
bool nb_lwip_inited = false;

// ─── Receive scheduling ───────────────────────────────────────
// Everything the host sends (video, audio, control) comes through one
// socket and one thread. Audio is a small packet every 5 ms and cannot wait
// behind the burst of full-size packets of a video frame: the WireGuard
// engine delivers the packets flagged here first.
static int wgs_priority_classifier(void *user, const void *data, size_t len) {
    (void)user;
    return wgs_is_latency_sensitive(data, len);
}

// The tunnel receive thread feeds every stream of the session: run it above
// the UI thread (0x20) and off the UI core, so drawing a frame never delays
// packet delivery. It spends most of its time blocked in the socket.
static void wgs_thread_setup(WgThreadName name, void *user) {
    (void)user;
    if (name != WG_THREAD_NAME_RECV) return;
    svcSetThreadPriority(CUR_THREAD_HANDLE, 0x1F);
    s32 preferred = -1;
    u64 mask = 0;
    if (R_SUCCEEDED(svcGetThreadCoreMask(&preferred, &mask, CUR_THREAD_HANDLE)) &&
        (mask & 0x2) && preferred != 1)
        svcSetThreadCoreMask(CUR_THREAD_HANDLE, 1, (u32)mask);
}

// ─── Recv callback (lwIP) ─────────────────────────────────────

static void proxy_listen_thread_start(void);
static void proxy_listen_thread_stop(void);

static int wg_to_lwip_cb(void *user, WgRecvSlot *slot, const void *data, size_t len) {
    (void)slot;
    struct netif *nif = (struct netif *)user;
    if (!nif || !g_ready) return 0;
    
    // Fast path DISABLED: bypassing lwIP checksums was corrupting video data
    // leading to FFmpeg decoder crashes (Instruction Abort in pred8x8l_vertical_left_9_c).
    // Route ALL data through lwIP for proper IP/UDP checksum verification.
    (void)data; (void)len;
    
    // Fall through to lwIP for TCP, ICMP, and all traffic
    mutexLock(&g_lwip_mutex);
    wg_netif_input(nif, data, len);
    mutexUnlock(&g_lwip_mutex);
    return 0;
}

// ============================================================
// PUBLIC API
// ============================================================

// The lwIP mutex is shared by every thread of every session; re-initialising
// it on each connect (as the first versions did) could reset it while the UI
// thread held it in wgs_poll().
static void nb_lwip_mutex_init_once(void) {
    static bool inited = false;
    if (!inited) { mutexInit(&g_lwip_mutex); inited = true; }
}

// ─── Plain WireGuard mode ─────────────────────────────────────

const char* wgs_find_config(void) {
    static const char *paths[] = { WGS_CONF_PRIMARY, WGS_CONF_FALLBACK };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
        FILE *f = fopen(paths[i], "rb");
        if (f) { fclose(f); return paths[i]; }
    }
    return NULL;
}

int wgs_init_from_file(const char *conf_path,
                              char *error_out, size_t error_size) {
    if (g_ready) return 0;
    if (error_out && error_size) *error_out = 0;
    char dummy[8];
    if (!error_out || !error_size) { error_out = dummy; error_size = sizeof(dummy); }

    if (!conf_path) conf_path = wgs_find_config();
    if (!conf_path) {
        snprintf(error_out, error_size, "fichier introuvable: %s", WGS_CONF_PRIMARY);
        return -1;
    }

    nb_lwip_mutex_init_once();

    static NbWgConf conf;   // large-ish, keep it off the caller's stack
    if (nb_wg_conf_load(conf_path, &conf, error_out, error_size) != 0)
        return -1;

    struct in_addr tip;
    if (inet_pton(AF_INET, conf.address, &tip) != 1) {
        snprintf(error_out, error_size, "Address invalide");
        nb_wg_conf_wipe(&conf);
        return -1;
    }

    // Never print keys. Endpoint/address are fine for nxlink debugging.
    fprintf(stderr, "[WGS] config %s: address=%s/%d endpoint=%s:%u allowed=%d psk=%d keepalive=%d\n",
            conf_path, conf.address, conf.address_prefix, conf.endpoint_host,
            conf.endpoint_port, conf.allowed_count, conf.has_preshared_key ? 1 : 0, conf.keepalive);

    WgConfig wcfg;
    memset(&wcfg, 0, sizeof(wcfg));
    memcpy(wcfg.private_key, conf.private_key, WG_KEY_LEN);
    memcpy(wcfg.peer_public_key, conf.public_key, WG_KEY_LEN);
    wcfg.tunnel_ip = tip;
    snprintf(wcfg.endpoint_host, sizeof(wcfg.endpoint_host), "%s", conf.endpoint_host);
    wcfg.endpoint_port = conf.endpoint_port;
    wcfg.keepalive_interval = (uint16_t)conf.keepalive;
    if (conf.has_preshared_key) {
        memcpy(wcfg.preshared_key, conf.preshared_key, WG_KEY_LEN);
        wcfg.has_preshared_key = 1;
    }

    g_tunnel = wg_init(&wcfg);
    memset(&wcfg, 0, sizeof(wcfg));
    if (!g_tunnel) {
        snprintf(error_out, error_size, "Endpoint introuvable (DNS): %s", conf.endpoint_host);
        nb_wg_conf_wipe(&conf);
        return -1;
    }
    wg_set_static_mode(g_tunnel, 1);
    for (int i = 0; i < conf.allowed_count; i++)
        wg_add_allowed_ip(g_tunnel, conf.allowed[i].net, conf.allowed[i].mask);

    snprintf(g_wg_endpoint, sizeof(g_wg_endpoint), "%s:%u", conf.endpoint_host, conf.endpoint_port);
    char addr_buf[32];
    snprintf(addr_buf, sizeof(addr_buf), "%s", conf.address);
    int mtu = conf.mtu;
    nb_wg_conf_wipe(&conf);

    // ── Handshake (we are the initiator: 3 attempts x ~5 s) ──
    int ret = wg_connect_ex(g_tunnel, 3);
    if (ret != WG_OK) {
        if (ret == WG_ERR_SOCKET)
            snprintf(error_out, error_size, "erreur reseau (socket UDP) vers %s", g_wg_endpoint);
        else
            snprintf(error_out, error_size,
                     "pas de reponse de %s (cles, port UDP ou horloge de la console ?)",
                     g_wg_endpoint);
        goto fail;
    }
    fprintf(stderr, "[WGS] handshake OK\n");

    // ── lwIP ──
    {
        if (!nb_lwip_inited) { lwip_init(); nb_lwip_inited = true; }
    }
    ip4_addr_t ipaddr, netmask, gw;
    ip4addr_aton(addr_buf, &ipaddr);
    // Point-to-point interface: routing is decided by AllowedIPs in the
    // netif output hook, so the netif is simply the default route.
    ip4addr_aton("255.255.255.255", &netmask);
    ip4addr_aton("0.0.0.0", &gw);

    mutexLock(&g_lwip_mutex);
    memset(&g_netif, 0, sizeof(g_netif));
    if (!netif_add(&g_netif, &ipaddr, &netmask, &gw, g_tunnel, wg_netif_init, ip_input)) {
        mutexUnlock(&g_lwip_mutex);
        snprintf(error_out, error_size, "netif_add");
        goto fail;
    }
    if (mtu >= 576 && mtu <= 1420) g_netif.mtu = (u16_t)mtu;
    netif_set_default(&g_netif);
    netif_set_up(&g_netif);
    netif_set_link_up(&g_netif);
    g_netif_up = true;
    mutexUnlock(&g_lwip_mutex);

    wg_set_recv_callback(g_tunnel, wg_to_lwip_cb, &g_netif);
    wg_set_priority_classifier(g_tunnel, wgs_priority_classifier, NULL);
    wg_thread_set_affinity_cb(wgs_thread_setup, NULL);
    snprintf(g_our_ip, sizeof(g_our_ip), "%s", addr_buf);
    g_ready = true;   // before wg_start: wg_to_lwip_cb drops packets until ready

    ret = wg_start(g_tunnel);
    if (ret != WG_OK) {
        snprintf(error_out, error_size, "wg_start: %d", ret);
        goto fail;
    }
    fprintf(stderr, "[WGS] tunnel up, IP=%s\n", g_our_ip);
    return 0;

fail:
    fprintf(stderr, "[WGS] init failed (%s)\n", error_out);
    wgs_shutdown();
    return -1;
}

int wgs_route_allowed(const char *ip) {
    if (!g_ready || !ip) return 0;
    char host[64];
    snprintf(host, sizeof(host), "%s", ip);
    char *colon = strchr(host, ':');
    if (colon) *colon = '\0';
    struct in_addr a;
    if (inet_pton(AF_INET, host, &a) != 1) return 0;
    return g_tunnel ? wg_route_allowed(g_tunnel, a.s_addr) : 0;
}

int wgs_status(char *buf, size_t buf_size) {
    if (!buf || !buf_size) return 0;
    buf[0] = 0;
    if (!g_ready || !g_tunnel) return 0;
    int age = wg_last_handshake_age(g_tunnel);
    if (age < 0)
        return snprintf(buf, buf_size, "%s - handshake en cours", g_wg_endpoint);
    return snprintf(buf, buf_size, "%s - dernier handshake il y a %d s", g_wg_endpoint, age);
}

void wgs_shutdown(void) {
    g_ready = false;
    // Teardown order: stop every traffic PRODUCER before the layer it feeds,
    // or still-running threads call into freed state (UAF → permanent wedge).
    wgs_proxy_stop();                                  // proxy/UDP threads use lwIP+WG
    if (g_tunnel) { wg_stop(g_tunnel); wg_close(g_tunnel); g_tunnel = NULL; }
    // lwIP: remove the netif and abort leftover pcbs so a reconnect starts
    // from a clean stack (lwip_init itself runs only once).
    if (g_netif_up) {
        mutexLock(&g_lwip_mutex);
        netif_set_link_down(&g_netif);
        netif_set_down(&g_netif);
        netif_remove(&g_netif);
        nb_socks_reset();
        mutexUnlock(&g_lwip_mutex);
        g_netif_up = false;
    }
    g_our_ip[0] = 0;
}

const char* wgs_get_ip(void) { return g_ready ? g_our_ip : NULL; }
int  wgs_is_ready(void)      { return g_ready ? 1 : 0; }

// ============================================================
// SOCKET WRAPPERS (lwIP raw TCP API)
// ============================================================

#define WGS_MAX_SOCKETS 16

typedef struct {
    struct tcp_pcb *pcb;
    bool connected;
    bool closed;
    bool error;
    uint8_t *recv_buf;
    size_t recv_len;
    size_t recv_off;
    bool recv_closed;
} NbSocket;

static NbSocket g_socks[WGS_MAX_SOCKETS];

// Abort every leftover lwIP socket and clear the table. Used at shutdown so
// a reconnect starts clean — stale pcb pointers from a previous session
// dangle into lwIP's static memp pools. Caller MUST hold g_lwip_mutex.
static void nb_socks_reset(void) {
    for (int i = 0; i < WGS_MAX_SOCKETS; i++) {
        NbSocket *s = &g_socks[i];
        if (s->pcb) {
            tcp_arg(s->pcb, NULL);
            tcp_recv(s->pcb, NULL);
            tcp_err(s->pcb, NULL);
            tcp_abort(s->pcb);
        }
        free(s->recv_buf);
        memset(s, 0, sizeof(NbSocket));
    }
}

static err_t tcp_recv_cb(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    NbSocket *s = (NbSocket *)arg;
    if (!p || err != ERR_OK) { s->closed = true; if (p) pbuf_free(p); return ERR_OK; }

    size_t plen = p->tot_len;
    uint8_t *nb = realloc(s->recv_buf, s->recv_len + plen);
    if (nb) {
        s->recv_buf = nb;
        pbuf_copy_partial(p, s->recv_buf + s->recv_len, plen, 0);
        s->recv_len += plen;
    }
    pbuf_free(p);
    tcp_recved(pcb, plen);
    tcp_output(pcb);  // flush ACK immediately — TLS needs low latency
    return ERR_OK;
}

static void tcp_err_cb(void *arg, err_t err) {
    (void)err;
    NbSocket *s = (NbSocket *)arg;
    // lwIP has ALREADY FREED the pcb when this callback runs. Clear our
    // pointer so close/send/recv never touch the dead pcb — touching it
    // corrupts the 8-slot memp pool (pcb may already belong to another
    // connection) and was the source of the IABT/ASCII-corruption crashes.
    s->pcb = NULL;
    s->error = true;
    s->closed = true;
}

static err_t tcp_connected_cb(void *arg, struct tcp_pcb *pcb, err_t err) {
    NbSocket *s = (NbSocket *)arg;
    if (err == ERR_OK) {
        s->connected = true;
        tcp_recv(pcb, tcp_recv_cb);
        tcp_err(pcb, tcp_err_cb);
    } else {
        s->error = true;
    }
    return ERR_OK;
}

int wgs_socket(void) {
    mutexLock(&g_lwip_mutex);
    for (int i = 0; i < WGS_MAX_SOCKETS; i++) {
        if (!g_socks[i].pcb && !g_socks[i].closed) {
            memset(&g_socks[i], 0, sizeof(NbSocket));
            struct tcp_pcb *pcb = tcp_new();
            if (!pcb) { mutexUnlock(&g_lwip_mutex); return -1; }
            g_socks[i].pcb = pcb;
            tcp_arg(pcb, &g_socks[i]);
            // Register the error callback NOW, not in connected_cb: an RST
            // during the SYN phase frees the pcb, and without errf set we'd
            // never know — s->pcb would dangle into the memp pool.
            tcp_err(pcb, tcp_err_cb);
            mutexUnlock(&g_lwip_mutex);
            return i;
        }
    }
    mutexUnlock(&g_lwip_mutex);
    return -1;
}

int wgs_connect(int fd, const char *remote_host, uint16_t port) {
    if (fd < 0 || fd >= WGS_MAX_SOCKETS) {
        WGS_INFO("[WGS-CONNECT] bad fd=%d\n", fd);
        return -1;
    }
    NbSocket *s = &g_socks[fd];
    if (!s->pcb) {
        WGS_INFO("[WGS-CONNECT] fd=%d no pcb\n", fd);
        return -1;
    }

    ip4_addr_t dest4;
    if (!ip4addr_aton(remote_host, &dest4)) {
        WGS_INFO("[WGS-CONNECT] bad IP: %s\n", remote_host);
        return -1;
    }
    ip_addr_t dest;
    ip_addr_copy_from_ip4(dest, dest4);

    // Poll lwIP to process any pending events
    wgs_poll();

    mutexLock(&g_lwip_mutex);
    WGS_INFO("[WGS-CONNECT] fd=%d → %s:%u (tcp_connect)...\n", fd, remote_host, port);
    err_t err = tcp_connect(s->pcb, &dest, port, tcp_connected_cb);
    mutexUnlock(&g_lwip_mutex);
    if (err != ERR_OK) {
        WGS_INFO("[WGS-CONNECT] tcp_connect() error=%d\n", err);
        return -1;
    }

    // Wait for connection (poll lwIP + WG, up to 5 seconds)
    for (int i = 0; i < 1000 && !s->connected && !s->error; i++) {
        wgs_poll();
        svcSleepThread(5e6);  // 5ms
        if (i > 0 && i % 100 == 0)
            WGS_INFO("[WGS-CONNECT] waiting... %d ms\n", i * 10);
    }
    if (!s->connected) {
        WGS_INFO("[WGS-CONNECT] TIMEOUT after 5s (connected=%d error=%d)\n", s->connected, s->error);
        return -1;
    }

    // Read local_port under the mutex — an RST processed on another thread
    // can free the pcb (err_cb NULLs s->pcb) at any moment.
    mutexLock(&g_lwip_mutex);
    uint16_t lport = s->pcb ? s->pcb->local_port : 0;
    mutexUnlock(&g_lwip_mutex);
    WGS_INFO("[WGS-CONNECT] OK fd=%d → %s:%u (local_port=%u)\n", fd, remote_host, port, lport);

    // Flush any pending RST/error events that arrived during connect wait
    wgs_poll();
    if (s->error || s->closed || !s->pcb) {
        WGS_INFO("[WGS-CONNECT] flush detected close (closed=%d error=%d)\n", s->closed, s->error);
        return -1;
    }
    
    return 0;
}

int wgs_send(int fd, const void *buf, size_t len) {
    if (fd < 0 || fd >= WGS_MAX_SOCKETS) return -1;
    NbSocket *s = &g_socks[fd];
    if (!s->pcb || !s->connected || s->closed || s->error) {
        WGS_INFO("[WGS-SEND] REJECT fd=%d pcb=%p conn=%d closed=%d error=%d\n",
                fd, (void*)s->pcb, s->connected, s->closed, s->error);
        return -1;
    }

    // lwIP raw TCP: split large sends into MSS-sized chunks
    // to avoid overflowing lwIP's internal buffers/queues
    size_t total_sent = 0;
    const uint8_t *data = (const uint8_t *)buf;
    
    while (total_sent < len) {
        size_t chunk = len - total_sent;
        if (chunk > 1400) chunk = 1400;  // well under TCP_MSS
        
        mutexLock(&g_lwip_mutex);
        // Re-validate: socket may have been closed during wgs_poll() gap
        if (!s->pcb || s->closed || s->error) {
            mutexUnlock(&g_lwip_mutex);
            WGS_INFO("[WGS-SEND] ABORT fd=%d closed mid-send\n", fd);
            return -1;
        }
        err_t err = tcp_write(s->pcb, data + total_sent, (u16_t)chunk, 1);
        if (err == ERR_OK) err = tcp_output(s->pcb);
        mutexUnlock(&g_lwip_mutex);
        if (err != ERR_OK) {
            WGS_INFO("[WGS-SEND] tcp_write/output error=%d (total=%zu/%zu)\n", err, total_sent, len);
            return -1;
        }
        
        total_sent += chunk;
        
        // Let lwIP process the output and any incoming ACKs.
        // Only pause between chunks for multi-chunk sends.
        // Single-chunk sends (most common) skip the sleep entirely.
        if (total_sent < len) {
            // Let lwIP process ACKs/retransmits, but DON'T call wgs_poll()
            // (which would re-enter Borealis mainLoop and cause recursion storms)
            mutexLock(&g_lwip_mutex);
            sys_check_timeouts();
            mutexUnlock(&g_lwip_mutex);
            svcSleepThread(500e3);  // 0.5ms between chunks
        }
    }
    
    // Only log for larger sends to avoid fprintf overhead on tiny packets
    if (len > 100) {
#if WGS_DEBUG_LOG
        WGS_INFO("[WGS-SEND] sent %zu bytes in %zu chunks\n", len, (len + 1399) / 1400);
#endif
    }
    return (int)len;
}

int wgs_recv(int fd, void *buf, size_t len) {
    if (fd < 0 || fd >= WGS_MAX_SOCKETS) return -1;
    NbSocket *s = &g_socks[fd];
    if (!s->pcb) return -1;

    // Poll until data arrives or connection closes
    int waited = 0;
    while (s->recv_off >= s->recv_len && !s->recv_closed && !s->closed && !s->error && waited < 300) {
        wgs_poll();
        svcSleepThread(10e6);
        waited++;
    }

    if (s->recv_off >= s->recv_len) {
        if (s->closed || s->recv_closed) return 0;
        if (s->error) return -1;
        return 0;
    }

    size_t avail = s->recv_len - s->recv_off;
    size_t n = avail < len ? avail : len;
    memcpy(buf, s->recv_buf + s->recv_off, n);
    s->recv_off += n;
    return (int)n;
}

// Non-blocking receive:
//   Returns >0: data bytes read
//   Returns 0: no data available yet (not an error, keep polling)
//   Returns -2: remote closed connection
//   Returns -1: error
int wgs_recv_nb(int fd, void *buf, size_t len) {
    if (fd < 0 || fd >= WGS_MAX_SOCKETS) return -1;
    NbSocket *s = &g_socks[fd];
    if (!s->pcb) return -1;

    // Run one poll cycle (processes timers, incoming packets)
    wgs_poll();

    if (s->recv_off >= s->recv_len) {
        if (s->closed || s->recv_closed) return -2;  // connection closed
        if (s->error) return -1;
        return 0;  // no data available, not an error
    }

    size_t avail = s->recv_len - s->recv_off;
    size_t n = avail < len ? avail : len;
    memcpy(buf, s->recv_buf + s->recv_off, n);
    s->recv_off += n;
    return (int)n;
}

void wgs_close(int fd) {
    if (fd < 0 || fd >= WGS_MAX_SOCKETS) return;
    NbSocket *s = &g_socks[fd];
    mutexLock(&g_lwip_mutex);
    if (s->pcb) {
        // Detach callbacks first: a half-closed pcb lingers (FIN_WAIT etc.)
        // and would otherwise fire err_cb later into this slot after it has
        // been reused for a new socket.
        tcp_arg(s->pcb, NULL);
        tcp_recv(s->pcb, NULL);
        tcp_err(s->pcb, NULL);
        // lwIP contract: if tcp_close fails (ERR_MEM) the pcb is NOT freed —
        // abort it instead of leaking a live pcb we no longer track.
        if (tcp_close(s->pcb) != ERR_OK)
            tcp_abort(s->pcb);
        s->pcb = NULL;
    }
    mutexUnlock(&g_lwip_mutex);
    // Flush lwIP timers + WG send queue to ensure FIN reaches peer immediately
    wgs_poll();
    free(s->recv_buf);
    memset(s, 0, sizeof(NbSocket));
}

// ============================================================
// TCP PROXY — native sockets on 127.0.0.1 → VPN
// ============================================================

#define PROXY_MAX_CONNS 4

typedef struct {
    int client_fd;          // native socket from accept
    int remote_fd;          // tunnel-side (lwIP) socket
    uint16_t remote_port;   // which Sunshine port to forward to
    bool active;
    bool pending_start;     // defer threadStart until after accept loop
    bool thread_valid;      // threadCreate succeeded — must be threadClose'd
    Thread thread;
    volatile bool running;
} ProxyConn;

static struct {
    int listen_fd;
    int listen_fd_https;   // HTTPS 47984
    int listen_fd_rtsp;    // RTSP 48010
    char remote_host[64];
    uint16_t remote_port;
    uint16_t remote_port_https;
    uint16_t remote_port_rtsp;
    volatile bool running;
    ProxyConn conns[PROXY_MAX_CONNS];
} g_proxy;

static void proxy_relay_thread(void *arg) {
    ProxyConn *c = (ProxyConn *)arg;
    uint8_t buf[8192];
    u64 total_client_bytes = 0, total_remote_bytes = 0, start_tick = armGetSystemTick();
    
    // Pacing: prevent rapid connect-close-reconnect to same host from
    // triggering remote-side race conditions (HTTPS close vs RTSP accept).
    static u64 g_last_connect_tick = 0;
    static Mutex g_pacing_mutex = {0};  // zero-init = unlocked on Switch
    mutexLock(&g_pacing_mutex);
    u64 now_tick = armGetSystemTick();
    s64 wait_ns = 100e6 - (now_tick - g_last_connect_tick);
    mutexUnlock(&g_pacing_mutex);
    if (wait_ns > 0) svcSleepThread(wait_ns);
    
    WGS_INFO("[WGS-RELAY] thread start: client_fd=%d target=%s:%u\n",
            c->client_fd, g_proxy.remote_host, c->remote_port);
    
    c->remote_fd = wgs_socket();
    WGS_INFO("[WGS-RELAY] remote socket=%d, now connecting...\n", c->remote_fd);
    if (c->remote_fd < 0) {
        WGS_INFO("[WGS-RELAY] FAIL: wgs_socket()=%d\n", c->remote_fd);
        if (c->client_fd >= 0) { bsdClose(c->client_fd); c->client_fd = -1; }
        c->active = false; return;
    }
    u64 t0 = armGetSystemTick();
    
    // Retry up to 3 times if Sunshine immediately closes (caused by async RST)
    for (int retry = 0; retry < 3; retry++) {
        if (wgs_connect(c->remote_fd, g_proxy.remote_host, c->remote_port) != 0) {
            if (retry < 2) {
                WGS_INFO("[WGS-RELAY] connect retry %d...\n", retry + 1);
                wgs_close(c->remote_fd);
                c->remote_fd = wgs_socket();
                if (c->remote_fd < 0) break;
                continue;
            }
            WGS_INFO("[WGS-RELAY] FAIL: connect after %.1f ms\n", (armGetSystemTick()-t0)/19200.0);
            if (c->remote_fd >= 0) { wgs_close(c->remote_fd); c->remote_fd = -1; }
            if (c->client_fd >= 0) { bsdClose(c->client_fd); c->client_fd = -1; }
            c->active = false; return;
        }
        break;
    }
    mutexLock(&g_pacing_mutex);
    g_last_connect_tick = armGetSystemTick();
    mutexUnlock(&g_pacing_mutex);
    WGS_INFO("[WGS-RELAY] connected in %.1f ms\n", (armGetSystemTick()-t0)/19200.0);
    
    int loop_count = 0;
    int had_data = 0;
    while (c->running) {
        loop_count++;
        int got_something = 0;
        
        struct pollfd pfd = {c->client_fd, POLLIN, 0};
        if (bsdPoll(&pfd, 1, 1) > 0) {
            ssize_t n = bsdRecv(c->client_fd, buf, sizeof(buf), 0);
            if (n <= 0) break;
            total_client_bytes += n;
            if (wgs_send(c->remote_fd, buf, n) >= 0) { had_data = 1; got_something = 1; }
        }
        
        if (c->remote_fd >= 0) {
            ssize_t n = wgs_recv_nb(c->remote_fd, buf, sizeof(buf));
            if (n > 0) {
                total_remote_bytes += n;
                bsdSend(c->client_fd, buf, n, 0);
                had_data = 1; got_something = 1;
            } else if (n == -2) {
                break;  // remote closed — match Go client behavior
            }
        }
    }
    
    u64 elapsed = armGetSystemTick() - start_tick;
    WGS_INFO("[WGS-RELAY] thread exit: loops=%d client=%lu remote=%lu elapsed=%.1fs\n",
            loop_count, (unsigned long)total_client_bytes, (unsigned long)total_remote_bytes, (double)elapsed / 19200000.0);
    
    // When remote (Sunshine) closes, tell Moonlight via SHUT_WR, then close.
    // The relay thread is this fd's only user, so closing here means every
    // accepted fd is closed exactly once and never goes stale. (Leaving it
    // open leaked one bsd socket per connection — after browsing a couple of
    // app lists the socket table exhausted and every host showed Unable.)
    if (c->client_fd >= 0) {
        bsdShutdown(c->client_fd, SHUT_WR);
        bsdClose(c->client_fd);
        c->client_fd = -1;
    }
    if (c->remote_fd >= 0) { wgs_close(c->remote_fd); c->remote_fd = -1; }
    c->active = false;
    
    // Update pacing timestamp on EXIT so next relay waits for this
    // connection to fully close before connecting to Sunshine.
    mutexLock(&g_pacing_mutex);
    g_last_connect_tick = armGetSystemTick();
    mutexUnlock(&g_pacing_mutex);
}

// Helper to create a proxy listener on a local port
static void create_listener(uint16_t local_port, uint16_t remote_port, int *out_fd) {
    *out_fd = -1;
    int fd = bsdSocket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;
    int on = 1;
    bsdSetSockOpt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(local_port);
    if (bsdBind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0 || bsdListen(fd, 5) < 0) {
        bsdClose(fd); return;
    }
    *out_fd = fd;
    WGS_INFO("[WGS-PROXY] also LISTENING on 127.0.0.1:%u → %s:%u\n",
            local_port, g_proxy.remote_host, remote_port);
}

int wgs_proxy_start(const char *remote_host, uint16_t remote_port) {
    WGS_INFO("[WGS-PROXY] START called: remote=%s:%u ready=%d running=%d\n",
            remote_host, remote_port, g_ready, g_proxy.running);
    if (!g_ready) { WGS_INFO("[WGS-PROXY] FAIL: not ready\n"); return -1; }
    if (g_proxy.running) { WGS_INFO("[WGS-PROXY] already running, ok\n"); return 0; }
    
    strncpy(g_proxy.remote_host, remote_host, sizeof(g_proxy.remote_host)-1);
    g_proxy.remote_port = remote_port;
    memset(g_proxy.conns, 0, sizeof(g_proxy.conns));
    // memset leaves client_fd/remote_fd == 0, and bsd fd 0 is a real socket
    // (the first one the app created — nxlink's stdio stream). Cleanup paths
    // gate on fd >= 0, so unused slots MUST be -1 or stop() closes fd 0.
    for (int i = 0; i < PROXY_MAX_CONNS; i++) {
        g_proxy.conns[i].client_fd = -1;
        g_proxy.conns[i].remote_fd = -1;
    }
    
    // Create native Switch socket on 127.0.0.1
    g_proxy.listen_fd = bsdSocket(AF_INET, SOCK_STREAM, 0);
    if (g_proxy.listen_fd < 0) {
        WGS_INFO("[WGS-PROXY] FAIL: socket() errno=%d\n", errno);
        return -1;
    }
    WGS_INFO("[WGS-PROXY] listen_fd=%d\n", g_proxy.listen_fd);
    
    int on = 1;
    bsdSetSockOpt(g_proxy.listen_fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(remote_port);
    
    if (bsdBind(g_proxy.listen_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        WGS_INFO("[WGS-PROXY] FAIL: bind() errno=%d\n", errno);
        bsdClose(g_proxy.listen_fd);
        return -1;
    }
    
    if (bsdListen(g_proxy.listen_fd, 5) < 0) {
        WGS_INFO("[WGS-PROXY] FAIL: listen() errno=%d\n", errno);
        bsdClose(g_proxy.listen_fd);
        return -1;
    }
    
    
    g_proxy.running = true;
    g_proxy.remote_port_https = 47984;
    g_proxy.remote_port_rtsp = 48010;
    WGS_INFO("[WGS-PROXY] LISTENING on 127.0.0.1:%u → %s:%u\n",
            remote_port, remote_host, remote_port);
    
    // Also listen on port 47984 (HTTPS)
    create_listener(47984, g_proxy.remote_port_https, &g_proxy.listen_fd_https);
    // Also listen on port 48010 (RTSP)
    create_listener(48010, g_proxy.remote_port_rtsp, &g_proxy.listen_fd_rtsp);
    
    // Start dedicated accept thread AFTER all listeners are ready
    proxy_listen_thread_start();
    return 0;
}

const char* wgs_proxy_target(void) {
    return (g_proxy.running && g_proxy.remote_host[0]) ? g_proxy.remote_host : "";
}

void wgs_proxy_stop(void) {
    if (!g_proxy.running) return;  // Was never started, nothing to stop
    WGS_INFO("[WGS-PROXY] STOP (caller=%p)\n", __builtin_return_address(0));
    // MUST set running=false + close listen fds BEFORE waiting for listen thread.
    // Otherwise the thread is stuck in bsdAccept() forever and gets killed mid-syscall.
    g_proxy.running = false;
    if (g_proxy.listen_fd >= 0) { bsdClose(g_proxy.listen_fd); g_proxy.listen_fd = -1; }
    if (g_proxy.listen_fd_https >= 0) { bsdClose(g_proxy.listen_fd_https); g_proxy.listen_fd_https = -1; }
    if (g_proxy.listen_fd_rtsp >= 0) { bsdClose(g_proxy.listen_fd_rtsp); g_proxy.listen_fd_rtsp = -1; }
    proxy_listen_thread_stop();  // now the thread will exit cleanly
    wgs_proxy_stop_udp();
    // Signal every relay thread FIRST, then join, then clean up. Closing an
    // active conn's fds while its thread is inside bsdPoll/bsdRecv is the
    // _socketGetFd fd-table race. After the join, threads have closed their
    // own fds (-1); anything still >= 0 is a conn whose thread never ran.
    for (int i = 0; i < PROXY_MAX_CONNS; i++)
        g_proxy.conns[i].running = false;
    for (int i = 0; i < PROXY_MAX_CONNS; i++) {
        ProxyConn *c = &g_proxy.conns[i];
        if (c->thread_valid) {
            threadWaitForExit(&c->thread);
            threadClose(&c->thread);
            c->thread_valid = false;
        }
        if (c->client_fd >= 0) { bsdClose(c->client_fd); c->client_fd = -1; }
        if (c->remote_fd >= 0) { wgs_close(c->remote_fd); c->remote_fd = -1; }
        memset(c, 0, sizeof(ProxyConn));
        c->client_fd = -1;
        c->remote_fd = -1;
    }
    WGS_INFO("[WGS-PROXY] STOP complete\n");
}

// Called from wgs_poll() — accept new proxy connections
static void proxy_poll_connections(void) {
    static bool in_proxy_poll = false;
    if (in_proxy_poll) return;  // re-entrancy guard: Borealis may trigger recursive call
    in_proxy_poll = true;
    if (!g_proxy.running) { in_proxy_poll = false; return; }
    
    // fd ownership: each relay thread closes its own client_fd exactly once
    // when it exits (Go client principle: single owner, Close() serialized).
    // Nothing here or in proxy_stop touches an fd a live thread still uses.
    
    for (int li = 0; li < 3; li++) {
        int lfd = (li == 0) ? g_proxy.listen_fd : (li == 1) ? g_proxy.listen_fd_https : g_proxy.listen_fd_rtsp;
        if (lfd < 0) continue;
        fd_set rfds; FD_ZERO(&rfds); FD_SET(lfd, &rfds);
        struct timeval tv = {0, 0};
        int sel = bsdSelect(lfd + 1, &rfds, NULL, NULL, &tv);
        if (sel < 0) { WGS_INFO("[WGS-PROXY] select error fd=%d ret=%d\n", lfd, sel); continue; }
        if (sel == 0) continue;
        uint16_t local_port = (li == 0) ? g_proxy.remote_port : (li == 1) ? g_proxy.remote_port_https : g_proxy.remote_port_rtsp;
        
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int client_fd = bsdAccept(lfd, (struct sockaddr*)&client_addr, &client_len);
        if (client_fd < 0) continue;
        
        char client_ip[32];
        inet_ntop(AF_INET, &client_addr.sin_addr, client_ip, sizeof(client_ip));
        WGS_INFO("[WGS-PROXY] ACCEPT fd=%d from %s:%d → remote=%u\n",
                client_fd, client_ip, ntohs(client_addr.sin_port), local_port);
        
        ProxyConn *c = NULL;
        for (int i = 0; i < PROXY_MAX_CONNS; i++) {
            if (!g_proxy.conns[i].active) {
                c = &g_proxy.conns[i];
                break;
            }
        }
        if (!c) { bsdClose(client_fd); continue; }  // all slots busy

        // Reap the slot's previous relay thread before reusing it —
        // memset over a live Thread struct leaks its handle + 64K stack.
        if (c->thread_valid) {
            threadWaitForExit(&c->thread);
            threadClose(&c->thread);
        }
        memset(c, 0, sizeof(ProxyConn));
        c->client_fd = client_fd;
        c->remote_fd = -1;
        c->remote_port = local_port;
        c->active = true;
        c->running = true;
        // Defer thread start to main thread (wgs_poll) to avoid
        // triggering Borealis rendering recursion during threadCreate.
        c->pending_start = true;
    }
    
    // Start any pending relay threads (safe — called from proxy listen thread)
    for (int i = 0; i < PROXY_MAX_CONNS; i++) {
        ProxyConn *pc = &g_proxy.conns[i];
        if (pc->pending_start) {
            WGS_INFO("[WGS-PROXY] starting relay for conn[%d] fd=%d\n", i, pc->client_fd);
            pc->pending_start = false;
            Result r = threadCreate(&pc->thread, proxy_relay_thread, pc, NULL, 0x10000, 0x30, -2);
            if (R_FAILED(r)) {
                WGS_INFO("[WGS-PROXY] threadCreate failed: 0x%x\n", r);
                bsdClose(pc->client_fd);
                pc->client_fd = -1;
                pc->active = false;
            } else {
                pc->thread_valid = true;
                threadStart(&pc->thread);
                WGS_INFO("[WGS-PROXY] relay thread started ok\n");
            }
        }
    }
    in_proxy_poll = false;
}

// ============================================================
// UDP RELAY — bridges native UDP sockets ↔ lwIP UDP through WG
// ============================================================

typedef struct {
    int local_fd;          // native UDP socket
    struct udp_pcb *pcb;   // lwIP UDP PCB
    uint16_t local_port;
    uint16_t remote_port;
    uint16_t client_port;  // Moonlight's source port (ephemeral)
    char remote_host[64];
    volatile bool running;
    Thread thread;
} UdpRelay;

#define UDP_RELAY_COUNT 5
static UdpRelay g_udp_relays[UDP_RELAY_COUNT];
static const uint16_t g_udp_ports[UDP_RELAY_COUNT] = {47998, 48000, 47999, 48002, 48010};

static void udp_lwip_recv_cb(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                              const ip_addr_t *addr, u16_t port) {
    UdpRelay *ur = (UdpRelay *)arg;
    if (!ur || !ur->running || !p) return;
    
    // Forward to Moonlight's ephemeral source port, not the well-known port.
    // Moonlight binds to port 0 (ephemeral), so we must track which port it uses.
    if (ur->client_port == 0) {
        WGS_INFO("[WGS-UDP] dropping lwIP recv port %u (client port unknown)\n", ur->local_port);
        pbuf_free(p);
        return;
    }
    
    struct sockaddr_in dest;
    memset(&dest, 0, sizeof(dest));
    dest.sin_family = AF_INET;
    dest.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dest.sin_port = ur->client_port;  // already network byte order from recvfrom
    
    // Decrypted datagrams arrive as one contiguous pbuf: forward the payload
    // in place. Only chained pbufs (reassembled fragments) need a copy.
    if (p->next == NULL) {
        (void)sendto(ur->local_fd, p->payload, p->len, 0, (struct sockaddr*)&dest, sizeof(dest));
    } else {
        static uint8_t buf[8820];   // only touched under g_lwip_mutex
        size_t len = p->tot_len;
        if (len > sizeof(buf)) len = sizeof(buf);
        pbuf_copy_partial(p, buf, (u16_t)len, 0);
        (void)sendto(ur->local_fd, buf, len, 0, (struct sockaddr*)&dest, sizeof(dest));
    }
    pbuf_free(p);
}

static void udp_relay_thread(void *arg) {
    UdpRelay *ur = (UdpRelay *)arg;
    uint8_t buf[8820];
    int idle_iters = 0;
    bool has_data = false;
    
    WGS_INFO("[WGS-UDP] relay started port %u → %s:%u\n",
            ur->local_port, ur->remote_host, ur->remote_port);
    
    while (ur->running) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ur->local_fd, &rfds);
        struct timeval tv_udp = {0, 100000};  // 100ms — check running flag more often
        int ret = select(ur->local_fd + 1, &rfds, NULL, NULL, &tv_udp);
        if (ret < 0) {
            WGS_INFO("[WGS-UDP] select() error fd=%d errno=%d\n", ur->local_fd, errno);
            break;
        }
        if (ret == 0) {
            // Don't call wgs_poll() — main loop handles lwIP every frame.
            // Calling it from relay threads races on in_poll + g_lwip_mutex.
            if (has_data && ++idle_iters > 150) {
                WGS_INFO("[WGS-UDP] timeout port %u (15s idle)\n", ur->local_port);
                break;
            }
            continue;
        }
        idle_iters = 0;
        has_data = true;
        
        struct sockaddr_in from;
        socklen_t from_len = sizeof(from);
        ssize_t n = recvfrom(ur->local_fd, buf, sizeof(buf), 0,
                             (struct sockaddr*)&from, &from_len);
        if (n <= 0) continue;
        
        // Track Moonlight's ephemeral source port so we can forward
        // responses back to the correct socket.
        if (from.sin_port != 0 && ur->client_port != from.sin_port) {
            ur->client_port = from.sin_port;
            WGS_INFO("[WGS-UDP] learned client port %u for relay port %u\n",
                    ntohs(ur->client_port), ur->local_port);
        }
        
        // Forward through lwIP UDP to remote peer
        // Lightweight debug: log video pings only, every 30th
        static int vid_send_count = 0;
        if (ur->local_port == 47998 && (++vid_send_count % 30 == 1))
            WGS_INFO("[WGS-UDP] send %zd bytes port %u → %s:%u (count=%d)\n",
                    n, ur->local_port, ur->remote_host, ur->remote_port, vid_send_count);
        
        ip4_addr_t dest;
        ip4addr_aton(ur->remote_host, &dest);
        // pbuf_alloc/pbuf_free use lwIP's heap allocator, which is NOT
        // thread-safe (NO_SYS=1) — they must be inside g_lwip_mutex too,
        // or they race the WG recv thread's pbuf alloc/free and corrupt
        // the lwIP freelist (arbitrary-write heap corruption mid-stream).
        mutexLock(&g_lwip_mutex);
        struct pbuf *p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)n, PBUF_RAM);
        if (p) {
            memcpy(p->payload, buf, n);
            udp_sendto(ur->pcb, p, (ip_addr_t*)&dest, ur->remote_port);
            pbuf_free(p);
        }
        mutexUnlock(&g_lwip_mutex);
    }
    
    WGS_INFO("[WGS-UDP] relay thread exit port %u\n", ur->local_port);
    // Don't touch local_fd or the pcb here — wgs_proxy_stop_udp owns
    // both and cleans them up after threadWaitForExit. (Setting local_fd=-1
    // here leaked the socket whenever this thread exited on its own, e.g.
    // the 15s idle timeout, because stop could no longer close it.)
}

int wgs_proxy_start_udp(const char *remote_host) {
    if (!g_ready) return -1;
    
    for (int i = 0; i < UDP_RELAY_COUNT; i++) {
        UdpRelay *ur = &g_udp_relays[i];
        if (ur->running) continue;
        
        uint16_t port = g_udp_ports[i];
        strncpy(ur->remote_host, remote_host, sizeof(ur->remote_host)-1);
        ur->remote_port = port;
        ur->local_port = port;
        ur->client_port = 0;  // will be learned from first Moonlight packet
        
        ur->local_fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (ur->local_fd < 0) { WGS_INFO("[WGS-UDP] socket failed\n"); continue; }
        WGS_INFO("[WGS-UDP] local_fd=%d for port %u\n", ur->local_fd, port);
        
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = htons(port);
        if (bind(ur->local_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            WGS_INFO("[WGS-UDP] bind port %u failed\n", port);
            close(ur->local_fd); continue;
        }
        
        int flags = fcntl(ur->local_fd, F_GETFL, 0);
        fcntl(ur->local_fd, F_SETFL, flags | O_NONBLOCK);
        
        mutexLock(&g_lwip_mutex);
        ur->pcb = udp_new();
        if (ur->pcb) {
            udp_bind(ur->pcb, IP_ADDR_ANY, port);
            udp_recv(ur->pcb, udp_lwip_recv_cb, ur);
        }
        mutexUnlock(&g_lwip_mutex);
        if (!ur->pcb) { close(ur->local_fd); continue; }
        
        ur->running = true;
        threadCreate(&ur->thread, udp_relay_thread, ur, NULL, 0x8000, 0x30, -2);
        threadStart(&ur->thread);
    }
    return 0;
}

void wgs_proxy_stop_udp(void) {
    // Signal every relay thread first; they re-check `running` each 100ms
    // select() tick. Join BEFORE closing local_fd — closing a socket while
    // its thread is inside select()/recvfrom() is the _read_r fd-table race.
    for (int i = 0; i < UDP_RELAY_COUNT; i++)
        g_udp_relays[i].running = false;
    for (int i = 0; i < UDP_RELAY_COUNT; i++) {
        UdpRelay *ur = &g_udp_relays[i];
        // pcb != NULL ⇔ this relay was started and not yet cleaned up.
        // Never-started slots are static-zeroed: local_fd == 0 there is NOT
        // a real fd (closing it killed innocent sockets), so skip them.
        if (!ur->pcb) continue;
        threadWaitForExit(&ur->thread);
        threadClose(&ur->thread);
        if (ur->local_fd >= 0) { close(ur->local_fd); ur->local_fd = -1; }
        // Remove the pcb only AFTER the relay thread exits — it calls
        // udp_sendto(ur->pcb) until then, and a freed pcb is a UAF.
        mutexLock(&g_lwip_mutex);
        udp_remove(ur->pcb);
        mutexUnlock(&g_lwip_mutex);
        ur->pcb = NULL;
        memset(ur, 0, sizeof(UdpRelay));
        ur->local_fd = -1;
    }
}

// wgs_poll: only lwIP timeouts (proxy accept runs on a dedicated thread).
// Never blocks the caller: this runs on the Borealis UI thread every frame,
// so a contended lwIP mutex must mean "skip this tick", not "freeze the UI".
void wgs_poll(void) {
    static volatile int in_poll = 0;
    if (__atomic_test_and_set(&in_poll, __ATOMIC_ACQUIRE)) return;
    if (g_ready && mutexTryLock(&g_lwip_mutex)) {
        sys_check_timeouts();
        mutexUnlock(&g_lwip_mutex);
    }
    __atomic_clear(&in_poll, __ATOMIC_RELEASE);
}

// Dedicated thread: accept() + threadCreate() must run outside Borealis mainLoop
// to prevent recursive callback storms (threadCreate triggers Borealis re-entrancy).
static void proxy_listen_thread(void *arg) {
    (void)arg;
    WGS_INFO("[WGS-PROXY-LISTEN] thread started\n");
    while (g_proxy.running) {
        proxy_poll_connections();
        svcSleepThread(20e6);
    }
    WGS_INFO("[WGS-PROXY-LISTEN] thread exit\n");
}
static Thread g_proxy_listen_thread = {0};
static void proxy_listen_thread_start(void) {
    if (g_proxy_listen_thread.handle == 0) {
        threadCreate(&g_proxy_listen_thread, proxy_listen_thread, NULL, NULL, 0x4000, 0x30, -2);
        threadStart(&g_proxy_listen_thread);
    }
}
static void proxy_listen_thread_stop(void) {
    if (g_proxy_listen_thread.handle != 0) {
        threadWaitForExit(&g_proxy_listen_thread);
        threadClose(&g_proxy_listen_thread);
        g_proxy_listen_thread.handle = 0;
    }
}

int wgs_canary_dump(char *buf, size_t buf_size) {
    int off = 0;
    if (g_tunnel && wg_canary_check(g_tunnel) == 0)
        off += snprintf(buf + off, buf_size - off, "[TUNNEL-CORRUPT 0x%lx/0x%lx]",
                        (unsigned long)g_tunnel->canary_begin,
                        (unsigned long)g_tunnel->canary_end);
    return off;
}
