// Classifies decrypted tunnel packets for receive scheduling (portable C,
// covered by the host tests).
#ifndef WG_CLASSIFY_H
#define WG_CLASSIFY_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WGS_PORT_VIDEO   47998
#define WGS_PORT_CONTROL 47999
#define WGS_PORT_AUDIO   48000

// 1 for an unfragmented IPv4/UDP packet sent from the host's audio or control
// port: small, periodic, and audible/perceptible when late.
int wgs_is_latency_sensitive(const void *ip_packet, size_t len);

#ifdef __cplusplus
}
#endif

#endif
