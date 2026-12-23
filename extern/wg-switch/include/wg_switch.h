// wg-switch — in-app WireGuard client for Nintendo Switch homebrew.
//
// The console has no TUN device, so the tunnel lives inside the app:
//
//   app → 127.0.0.1 (TCP/UDP proxy) → embedded lwIP → WireGuard (wg-nx) → UDP
//
// Configuration is a standard wg-quick style file:
//   [Interface] PrivateKey / Address / DNS (ignored) / MTU
//   [Peer]      PublicKey / PresharedKey (optional) / Endpoint /
//               AllowedIPs / PersistentKeepalive
#ifndef WG_SWITCH_H
#define WG_SWITCH_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

// ─── Lifecycle ────────────────────────────────────────────────

// Default configuration locations, tried in this order.
#define WGS_CONF_PRIMARY   "sdmc:/config/moonlight-wireguard/wg0.conf"
#define WGS_CONF_FALLBACK  "sdmc:/switch/Moonlight-Switch/wg0.conf"

// Returns the first existing default configuration path, or NULL.
const char* wgs_find_config(void);

// Bring the tunnel up from a configuration file (NULL = default locations).
// Blocks during the handshake (up to ~15 s). Returns 0 on success, negative
// on error; error_out gets a readable reason and never any key material.
int  wgs_init_from_file(const char *conf_path, char *error_out, size_t error_size);

// Stop the proxy and the tunnel. Safe to call when not connected.
void wgs_shutdown(void);

// Our tunnel IP (e.g. "10.0.0.2"), NULL if not connected.
const char* wgs_get_ip(void);

// 1 if the tunnel is up and ready for traffic.
int  wgs_is_ready(void);

// 1 if `ip` (dotted IPv4, an optional ":port" suffix is ignored) is covered
// by AllowedIPs of the active tunnel.
int  wgs_route_allowed(const char *ip);

// One-line status for a UI ("host:port - last handshake 12 s ago").
// Returns the number of characters written (0 when not connected).
int  wgs_status(char *buf, size_t buf_size);

// MUST be called regularly (every frame / ~16 ms): drives lwIP timers
// (TCP retransmissions...). Never blocks.
void wgs_poll(void);

// ─── Local proxy ──────────────────────────────────────────────
// Listens on 127.0.0.1 and forwards to remote_host through the tunnel:
// TCP remote_port (47989) + 47984 + 48010, UDP 47998/47999/48000/48002/48010.
// One remote host at a time: stop, then start again to switch.
int  wgs_proxy_start(const char *remote_host, uint16_t remote_port);
int  wgs_proxy_start_udp(const char *remote_host);
void wgs_proxy_stop(void);        // stops TCP and UDP
void wgs_proxy_stop_udp(void);
// Host the proxy currently routes to ("" if it is not running).
const char* wgs_proxy_target(void);

// ─── Raw TCP sockets through the tunnel (used by the proxy) ───
int  wgs_socket(void);
int  wgs_connect(int fd, const char *remote_host, uint16_t port);
int  wgs_send(int fd, const void *buf, size_t len);
int  wgs_recv(int fd, void *buf, size_t len);
int  wgs_recv_nb(int fd, void *buf, size_t len);
void wgs_close(int fd);

// Debug: writes tunnel struct corruption info to buf, returns length (0 = ok).
int  wgs_canary_dump(char *buf, size_t buf_size);

#ifdef __cplusplus
}
#endif

#endif
