// Standard WireGuard configuration file ([Interface] / [Peer]) parser.
// Pure C, no platform dependency (unit-tested on the host).
#ifndef WG_CONF_H
#define WG_CONF_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NB_WG_MAX_ALLOWED 16
#define NB_WG_KEY_LEN     32

typedef struct {
    // [Interface]
    uint8_t  private_key[NB_WG_KEY_LEN];
    char     address[32];            // tunnel IPv4, without the /prefix
    int      address_prefix;         // prefix from "Address = a.b.c.d/NN" (32 if absent)
    int      mtu;                    // 0 = default (1420)
    char     dns[64];                // informational only (first DNS entry)

    // [Peer]
    uint8_t  public_key[NB_WG_KEY_LEN];
    uint8_t  preshared_key[NB_WG_KEY_LEN];
    bool     has_preshared_key;
    char     endpoint_host[256];
    uint16_t endpoint_port;
    int      keepalive;              // seconds, 0 = off
    struct { uint32_t net; uint32_t mask; } allowed[NB_WG_MAX_ALLOWED]; // network byte order
    int      allowed_count;
    int      ignored_ipv6;           // number of IPv6 entries that were skipped
} NbWgConf;

// Parse a configuration held in memory. Returns 0 on success; on error
// returns -1 and writes a human readable reason (never any key material).
int nb_wg_conf_parse(const char *text, size_t len, NbWgConf *out,
                     char *err, size_t err_size);

// Read and parse a file. Same return convention.
int nb_wg_conf_load(const char *path, NbWgConf *out, char *err, size_t err_size);

// Wipe key material.
void nb_wg_conf_wipe(NbWgConf *conf);

#ifdef __cplusplus
}
#endif

#endif
