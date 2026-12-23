// Host test: drives the real wg-nx code in plain WireGuard (static) mode
// against an independent Python implementation of the protocol
// (wg_responder.py). Keys are generated at run time by run.sh.
#include "wg_conf.h"
#include "wireguard.h"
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
