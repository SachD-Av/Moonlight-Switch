//
//  vpn_bridge.h
//  Moonlight
//
//  Single include point for the in-app WireGuard tunnel provided by
//  extern/wg-switch. The library only exists for the original Nintendo
//  Switch; every other platform gets no-op stubs so the shared UI code
//  builds unchanged.
//

#pragma once

#if defined(__SWITCH__) && !defined(__SWITCH2__)
#define MOONLIGHT_VPN 1
#include "wg_switch.h"
#else
#include <cstddef>
#include <cstdint>
inline int wgs_init_from_file(const char*, char* err, size_t n) {
    if (err && n) err[0] = 0;
    return -1;
}
inline const char* wgs_find_config() { return nullptr; }
inline int wgs_route_allowed(const char*) { return 0; }
inline int wgs_status(char* buf, size_t n) {
    if (buf && n) buf[0] = 0;
    return 0;
}
inline void wgs_shutdown() {}
inline const char* wgs_get_ip() { return nullptr; }
inline int wgs_is_ready() { return 0; }
inline void wgs_poll() {}
inline int wgs_proxy_start(const char*, uint16_t) { return -1; }
inline void wgs_proxy_stop() {}
inline const char* wgs_proxy_target() { return ""; }
inline int wgs_proxy_start_udp(const char*) { return -1; }
#endif
