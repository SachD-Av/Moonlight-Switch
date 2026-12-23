#include "wg_classify.h"
#include <stdint.h>

int wgs_is_latency_sensitive(const void *ip_packet, size_t len) {
    const uint8_t *ip = (const uint8_t *)ip_packet;
    if (len < 28 || (ip[0] >> 4) != 4 || ip[9] != 17) return 0;      // IPv4 + UDP only
    if ((((uint16_t)ip[6] << 8) | ip[7]) & 0x3FFF) return 0;          // fragments: keep order
    size_t ihl = (size_t)(ip[0] & 0x0F) * 4;
    if (ihl < 20 || len < ihl + 8) return 0;
    uint16_t sport = (uint16_t)(((uint16_t)ip[ihl] << 8) | ip[ihl + 1]);
    return sport == WGS_PORT_AUDIO || sport == WGS_PORT_CONTROL;
}
