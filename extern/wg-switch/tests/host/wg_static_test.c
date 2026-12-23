// Host test: drives the real wg-nx code in plain WireGuard (static) mode
// against an independent Python implementation of the protocol
// (wg_responder.py). Keys are generated at run time by run.sh.
#include "wg_conf.h"
#include "wireguard.h"
#include "wg_classify.h"
#include <stdlib.h>
#include <time.h>
#include "wg_internal.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static volatile int g_echo_ok = 0, g_echo_bad = 0;
static uint8_t g_expect[1400];
static size_t g_expect_len = 0;

static int on_recv(void *user, WgRecvSlot *slot, const void *data, size_t len) {
    (void)user; (void)slot;
    if (len == g_expect_len && memcmp(data, g_expect, len) == 0) g_echo_ok++;
    else g_echo_bad++;
    return 0;
}

// ─── Stream scenario (audio behind video bursts) ─────────────
// The consumer models the console: handing one packet to the application
// costs a fixed time (loopback sendto through the bsd service), so a burst of
// video packets takes several milliseconds to deliver.
#define DELIVERY_COST_NS 300000   // per packet

static volatile int g_stream_mode = 0, g_stream_done = 0;
static int g_audio_n = 0, g_audio_lost = 0, g_video_n = 0;
static uint32_t g_audio_next = 0;
static double g_late_ms[8192];

static uint64_t now_real_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static void burn(uint64_t ns) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t end = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec + ns;
    for (;;) {
        clock_gettime(CLOCK_MONOTONIC, &ts);
        if ((uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec >= end) break;
    }
}
static int on_stream(void *user, WgRecvSlot *slot, const void *data, size_t len) {
    (void)user; (void)slot;
    const uint8_t *p = data;
    if (len < 40) return 0;
    uint16_t sport = (uint16_t)((p[20] << 8) | p[21]);
    uint32_t seq; uint64_t sent;
    memcpy(&seq, p + 28, 4); memcpy(&sent, p + 32, 8);
    burn(DELIVERY_COST_NS);
    if (sport == WGS_PORT_AUDIO) {
        if (seq == 0xFFFFFFFFu) { g_stream_done = 1; return 0; }
        if (seq > g_audio_next) g_audio_lost += (int)(seq - g_audio_next);
        g_audio_next = seq + 1;
        if (g_audio_n < 8192) g_late_ms[g_audio_n] = (double)(now_real_ns() - sent) / 1e6;
        g_audio_n++;
    } else {
        g_video_n++;
    }
    return 0;
}
static int cmp_d(const void *a, const void *b) { double x = *(const double*)a, y = *(const double*)b; return x < y ? -1 : x > y; }
static int classify(void *user, const void *data, size_t len) { (void)user; return wgs_is_latency_sensitive(data, len); }

// Returns the 99th percentile of audio lateness (ms), <0 on failure.
static double stream_round(WgTunnel *tun, int prioritise, int secs, int burst) {
    g_audio_n = g_audio_lost = g_video_n = 0; g_audio_next = 0; g_stream_done = 0;
    wg_set_priority_classifier(tun, prioritise ? classify : NULL, NULL);
    wg_set_recv_callback(tun, on_stream, NULL);
    char cmd[64]; snprintf(cmd, sizeof(cmd), "STREAM:%d:%d", secs, burst);
    if (wg_send(tun, cmd, strlen(cmd)) < 0) return -1;
    for (int t = 0; t < (secs + 5) * 100 && !g_stream_done; t++) usleep(10000);
    if (!g_stream_done || g_audio_n < 10) return -1;
    int n = g_audio_n < 8192 ? g_audio_n : 8192;
    qsort(g_late_ms, n, sizeof(double), cmp_d);
    double p50 = g_late_ms[n / 2], p99 = g_late_ms[(n * 99) / 100], mx = g_late_ms[n - 1];
    printf("stream %-12s audio=%d lost=%d video=%d | audio lateness p50=%.2f ms p99=%.2f ms max=%.2f ms\n",
           prioritise ? "(priority)" : "(plain FIFO)", g_audio_n, g_audio_lost, g_video_n, p50, p99, mx);
    return g_audio_lost > g_audio_n / 50 ? -1 : p99;
}

static int echo_round(WgTunnel *tun, size_t len, int wait_ms) {
    uint8_t out[1400];
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(i * 7 + len);
    for (size_t i = 0; i < len; i++) g_expect[i] = out[len - 1 - i]; // responder reverses
    g_expect_len = len;
    int before = g_echo_ok;
    int r = wg_send(tun, out, len);
    if (r < 0) return r;
    for (int t = 0; t < wait_ms / 10 && g_echo_ok == before; t++) usleep(10000);
    return g_echo_ok > before ? 0 : -100;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s wg0.conf [long]\n", argv[0]); return 2; }
    int long_run = argc > 2 && strcmp(argv[2], "long") == 0;
    NbWgConf conf; char err[256];
    if (nb_wg_conf_load(argv[1], &conf, err, sizeof(err)) != 0) { printf("FAIL parse: %s\n", err); return 1; }
    printf("parsed: address=%s/%d endpoint=%s:%u allowed=%d psk=%d ka=%d mtu=%d\n", conf.address,
           conf.address_prefix, conf.endpoint_host, conf.endpoint_port, conf.allowed_count,
           conf.has_preshared_key, conf.keepalive, conf.mtu);

    WgConfig w; memset(&w, 0, sizeof(w));
    memcpy(w.private_key, conf.private_key, 32);
    memcpy(w.peer_public_key, conf.public_key, 32);
    inet_pton(AF_INET, conf.address, &w.tunnel_ip);
    snprintf(w.endpoint_host, sizeof(w.endpoint_host), "%s", conf.endpoint_host);
    w.endpoint_port = conf.endpoint_port;
    w.keepalive_interval = (uint16_t)conf.keepalive;
    if (conf.has_preshared_key) { memcpy(w.preshared_key, conf.preshared_key, 32); w.has_preshared_key = 1; }

    WgTunnel *tun = wg_init(&w);
    if (!tun) { printf("FAIL wg_init\n"); return 1; }
    wg_set_static_mode(tun, 1);
    for (int i = 0; i < conf.allowed_count; i++) wg_add_allowed_ip(tun, conf.allowed[i].net, conf.allowed[i].mask);

    struct in_addr a;
    inet_pton(AF_INET, "10.4.196.77", &a);  int in1 = wg_route_allowed(tun, a.s_addr);
    inet_pton(AF_INET, "192.168.1.50", &a); int in2 = wg_route_allowed(tun, a.s_addr);
    inet_pton(AF_INET, "8.8.8.8", &a);      int out1 = wg_route_allowed(tun, a.s_addr);
    printf("allowed-ips: 10.4.196.77=%d 192.168.1.50=%d 8.8.8.8=%d\n", in1, in2, out1);
    if (!in1 || !in2 || out1) { printf("FAIL allowed-ips\n"); return 1; }

    int r = wg_connect_ex(tun, 3);
    if (r != WG_OK) { printf("FAIL handshake: %d\n", r); return 1; }
    printf("PASS handshake\n");
    wg_set_recv_callback(tun, on_recv, NULL);
    if (wg_start(tun) != WG_OK) { printf("FAIL wg_start\n"); return 1; }

    static const size_t sizes[] = {1, 20, 64, 577, 1024, 1392};
    for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
        r = echo_round(tun, sizes[i], 2000);
        if (r != 0) { printf("FAIL echo len=%zu (%d)\n", sizes[i], r); return 1; }
    }
    printf("PASS echo (6 sizes), bad=%d\n", g_echo_bad);

    // Audio behind video bursts: 60 fps x 40 packets (~20 Mbit/s) + audio every 5 ms.
    {
        double fifo = stream_round(tun, 0, 4, 40);
        double prio = stream_round(tun, 1, 4, 40);
        if (fifo < 0 || prio < 0) { printf("FAIL stream (loss or timeout)\n"); return 1; }
        if (prio > 3.0 || prio > fifo / 2) { printf("FAIL audio priority (p99 %.2f ms vs %.2f ms FIFO)\n", prio, fifo); return 1; }
        printf("PASS audio priority (p99 %.2f ms -> %.2f ms)\n", fifo, prio);
        wg_set_priority_classifier(tun, NULL, NULL);
        wg_set_recv_callback(tun, on_recv, NULL);
    }

    if (long_run) {
        // 1) the responder drops its session after 12 echoes ("server reboot"):
        //    data goes unanswered, the client must re-handshake by itself.
        for (int i = 0; i < 6; i++) echo_round(tun, 100, 300);
        int recovered = 0;
        for (int t = 0; t < 40 && !recovered; t++) { if (echo_round(tun, 200, 1000) == 0) recovered = 1; }
        printf("%s dead-peer recovery\n", recovered ? "PASS" : "FAIL");
        if (!recovered) return 1;
        // 2) stay up past REKEY_AFTER_TIME (120 s) with traffic every second.
        int fails = 0, rounds = 0;
        for (int t = 0; t < 135; t++) { rounds++; if (echo_round(tun, 300, 900) != 0) fails++; sleep(1); }
        printf("rekey window: %d rounds, %d lost, handshake age now %d s\n", rounds, fails, wg_last_handshake_age(tun));
        if (fails > 2 || wg_last_handshake_age(tun) > 60) { printf("FAIL rekey\n"); return 1; }
        printf("PASS rekey\n");
    }

    wg_stop(tun);
    wg_close(tun);
    printf("ALL PASS\n");
    return 0;
}
