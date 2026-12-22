//
//  vpn_bridge.h
//  Moonlight
//
//  Single include point for the in-app VPN (NetBird / plain WireGuard)
//  provided by extern/netbird-switch. The library only exists for the
//  original Nintendo Switch; every other platform gets no-op stubs so the
//  shared UI code builds unchanged.
//

#pragma once

#if defined(__SWITCH__) && !defined(__SWITCH2__)
#define MOONLIGHT_VPN 1
extern "C" {
#include "netbird.h"
}
#else
#include <cstddef>
#include <cstdint>
inline int netbird_init(const char*, const char*, char* err, size_t n) {
    if (err && n) err[0] = 0;
    return -1;
}
inline int netbird_wg_init_from_file(const char*, char* err, size_t n) {
    if (err && n) err[0] = 0;
    return -1;
}
inline const char* netbird_wg_find_config() { return nullptr; }
inline int netbird_is_static_wg() { return 0; }
inline int netbird_route_allowed(const char*) { return 0; }
inline int netbird_wg_status(char* buf, size_t n) {
    if (buf && n) buf[0] = 0;
    return 0;
}
inline void netbird_shutdown() {}
inline const char* netbird_get_ip() { return nullptr; }
inline int netbird_is_ready() { return 0; }
inline void netbird_poll() {}
inline int netbird_proxy_start(const char*, uint16_t) { return -1; }
inline void netbird_proxy_stop() {}
inline const char* netbird_proxy_target() { return ""; }
inline int netbird_proxy_start_udp(const char*) { return -1; }
inline int netbird_get_peer_count() { return 0; }
inline bool netbird_get_peer(int, char*, size_t, char*, size_t) { return false; }
inline int netbird_peer_reachable(const char*, uint16_t, int) { return 0; }
#define NETBIRD_WG_CONF_PRIMARY ""
#define NETBIRD_WG_CONF_FALLBACK ""
#endif
