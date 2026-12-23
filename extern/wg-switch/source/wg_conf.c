// Standard WireGuard configuration file parser (wg-quick format).
//
//   [Interface]
//   PrivateKey = <base64>
//   Address = 10.4.196.5/24
//   DNS = 10.4.196.1            (accepted, not used: hosts are reached by IP)
//   MTU = 1420                  (optional)
//
//   [Peer]
//   PublicKey = <base64>
//   PresharedKey = <base64>     (optional)
//   Endpoint = vpn.example.org:51820
//   AllowedIPs = 10.4.196.0/24, 192.168.1.0/24
//   PersistentKeepalive = 25    (optional)
//
// Only the first [Peer] section is used. IPv6 entries are skipped.
// Error messages never contain key material.
#include "wg_conf.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void set_err(char *err, size_t n, const char *msg) {
    if (err && n) snprintf(err, n, "%s", msg);
}

static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

// Strict decode of a 32-byte key: exactly 44 chars, single '=' padding.
static int decode_key(const char *s, uint8_t out[NB_WG_KEY_LEN]) {
    if (strlen(s) != 44 || s[43] != '=') return -1;
    uint8_t buf[33];
    int o = 0;
    for (int i = 0; i < 44; i += 4) {
        int v[4];
        for (int j = 0; j < 4; j++) {
            if (i + j == 43) { v[j] = 0; continue; }
            v[j] = b64_val((unsigned char)s[i + j]);
            if (v[j] < 0) return -1;
        }
        uint32_t w = ((uint32_t)v[0] << 18) | ((uint32_t)v[1] << 12) |
                     ((uint32_t)v[2] << 6) | (uint32_t)v[3];
        buf[o++] = (uint8_t)(w >> 16);
        buf[o++] = (uint8_t)(w >> 8);
        buf[o++] = (uint8_t)w;
    }
    // 44 chars decode to 33 bytes, the last one is padding and must be 0.
    if ((b64_val((unsigned char)s[42]) & 0x03) != 0) { memset(buf, 0, sizeof(buf)); return -1; }
    memcpy(out, buf, NB_WG_KEY_LEN);
    memset(buf, 0, sizeof(buf));
    return 0;
}

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
    return s;
}

// Parse "a.b.c.d" into network byte order. Returns 0 on success.
static int parse_ipv4(const char *s, uint32_t *out) {
    unsigned parts[4];
    int n = 0;
    const char *p = s;
    for (n = 0; n < 4; n++) {
        if (!isdigit((unsigned char)*p)) return -1;
        unsigned v = 0;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            v = v * 10 + (unsigned)(*p - '0');
            if (v > 255 || ++digits > 3) return -1;
            p++;
        }
        parts[n] = v;
        if (n < 3) { if (*p != '.') return -1; p++; }
    }
    if (*p != '\0') return -1;
    uint8_t b[4] = {(uint8_t)parts[0], (uint8_t)parts[1], (uint8_t)parts[2], (uint8_t)parts[3]};
    memcpy(out, b, 4);
    return 0;
}

static uint32_t prefix_mask(int prefix) {
    uint32_t host = prefix == 0 ? 0 : (0xFFFFFFFFu << (32 - prefix));
    uint8_t b[4] = {(uint8_t)(host >> 24), (uint8_t)(host >> 16), (uint8_t)(host >> 8), (uint8_t)host};
    uint32_t net;
    memcpy(&net, b, 4);
    return net;
}

// "a.b.c.d[/NN]" → ip (network order) + prefix. Returns 0 ok, 1 = IPv6 (skip), -1 = bad.
static int parse_cidr(char *s, uint32_t *ip, int *prefix) {
    if (strchr(s, ':')) return 1;
    *prefix = 32;
    char *slash = strchr(s, '/');
    if (slash) {
        *slash = '\0';
        char *end = NULL;
        long v = strtol(slash + 1, &end, 10);
        if (end == slash + 1 || *end != '\0' || v < 0 || v > 32) return -1;
        *prefix = (int)v;
    }
    return parse_ipv4(s, ip) == 0 ? 0 : -1;
}

int nb_wg_conf_parse(const char *text, size_t len, NbWgConf *out,
                     char *err, size_t err_size) {
    if (!text || !out) { set_err(err, err_size, "internal error"); return -1; }
    memset(out, 0, sizeof(*out));
    out->address_prefix = 32;

    bool have_priv = false, have_pub = false, have_addr = false, have_endpoint = false;
    enum { SEC_NONE, SEC_INTERFACE, SEC_PEER, SEC_SKIP } sec = SEC_NONE;
    int peers_seen = 0;

    // Skip an UTF-8 BOM (Windows editors).
    if (len >= 3 && (unsigned char)text[0] == 0xEF && (unsigned char)text[1] == 0xBB &&
        (unsigned char)text[2] == 0xBF) { text += 3; len -= 3; }

    size_t pos = 0;
    char line[1024];
    while (pos < len) {
        size_t eol = pos;
        while (eol < len && text[eol] != '\n') eol++;
        size_t n = eol - pos;
        if (n >= sizeof(line)) n = sizeof(line) - 1;
        memcpy(line, text + pos, n);
        line[n] = '\0';
        pos = eol + 1;

        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *l = trim(line);
        if (*l == '\0' || *l == ';') continue;

        if (*l == '[') {
            if (strcasecmp(l, "[Interface]") == 0) sec = SEC_INTERFACE;
            else if (strcasecmp(l, "[Peer]") == 0) sec = (++peers_seen == 1) ? SEC_PEER : SEC_SKIP;
            else sec = SEC_SKIP;
            continue;
        }

        char *eq = strchr(l, '=');
        if (!eq) continue;
        *eq = '\0';
        char *key = trim(l);
        char *val = trim(eq + 1);

        if (sec == SEC_INTERFACE) {
            if (strcasecmp(key, "PrivateKey") == 0) {
                if (decode_key(val, out->private_key) != 0) {
                    set_err(err, err_size, "PrivateKey invalide (base64 de 44 caracteres attendu)");
                    goto fail;
                }
                have_priv = true;
            } else if (strcasecmp(key, "Address") == 0) {
                // first IPv4 entry of a comma separated list
                char *save = NULL;
                for (char *tok = strtok_r(val, ",", &save); tok && !have_addr; tok = strtok_r(NULL, ",", &save)) {
                    char *t = trim(tok);
                    uint32_t ip; int prefix;
                    int r = parse_cidr(t, &ip, &prefix);
                    if (r == 1) { out->ignored_ipv6++; continue; }
                    if (r != 0) { set_err(err, err_size, "Address invalide dans [Interface]"); goto fail; }
                    const uint8_t *b = (const uint8_t *)&ip;
                    snprintf(out->address, sizeof(out->address), "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
                    out->address_prefix = prefix;
                    have_addr = true;
                }
            } else if (strcasecmp(key, "DNS") == 0) {
                char *comma = strchr(val, ',');
                if (comma) *comma = '\0';
                snprintf(out->dns, sizeof(out->dns), "%s", trim(val));
            } else if (strcasecmp(key, "MTU") == 0) {
                int v = atoi(val);
                if (v >= 576 && v <= 1500) out->mtu = v;
            }
        } else if (sec == SEC_PEER) {
            if (strcasecmp(key, "PublicKey") == 0) {
                if (decode_key(val, out->public_key) != 0) {
                    set_err(err, err_size, "PublicKey invalide dans [Peer]");
                    goto fail;
                }
                have_pub = true;
            } else if (strcasecmp(key, "PresharedKey") == 0) {
                if (decode_key(val, out->preshared_key) != 0) {
                    set_err(err, err_size, "PresharedKey invalide dans [Peer]");
                    goto fail;
                }
                out->has_preshared_key = true;
            } else if (strcasecmp(key, "Endpoint") == 0) {
                if (val[0] == '[') {
                    set_err(err, err_size, "Endpoint IPv6 non supporte (utiliser un nom ou une IPv4)");
                    goto fail;
                }
                char *colon = strrchr(val, ':');
                if (!colon || colon == val || strchr(val, ':') != colon) {
                    set_err(err, err_size, "Endpoint invalide (attendu: hote:port)");
                    goto fail;
                }
                *colon = '\0';
                char *end = NULL;
                long port = strtol(colon + 1, &end, 10);
                if (end == colon + 1 || *end != '\0' || port < 1 || port > 65535) {
                    set_err(err, err_size, "Port de l'Endpoint invalide");
                    goto fail;
                }
                char *host = trim(val);
                if (strlen(host) >= sizeof(out->endpoint_host) || *host == '\0') {
                    set_err(err, err_size, "Endpoint invalide (attendu: hote:port)");
                    goto fail;
                }
                snprintf(out->endpoint_host, sizeof(out->endpoint_host), "%s", host);
                out->endpoint_port = (uint16_t)port;
                have_endpoint = true;
            } else if (strcasecmp(key, "AllowedIPs") == 0) {
                char *save = NULL;
                for (char *tok = strtok_r(val, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
                    char *t = trim(tok);
                    if (*t == '\0') continue;
                    uint32_t ip; int prefix;
                    int r = parse_cidr(t, &ip, &prefix);
                    if (r == 1) { out->ignored_ipv6++; continue; }
                    if (r != 0) { set_err(err, err_size, "AllowedIPs invalide dans [Peer]"); goto fail; }
                    if (out->allowed_count >= NB_WG_MAX_ALLOWED) {
                        set_err(err, err_size, "Trop d'entrees AllowedIPs (16 maximum)");
                        goto fail;
                    }
                    uint32_t mask = prefix_mask(prefix);
                    out->allowed[out->allowed_count].net = ip & mask;
                    out->allowed[out->allowed_count].mask = mask;
                    out->allowed_count++;
                }
            } else if (strcasecmp(key, "PersistentKeepalive") == 0) {
                int v = (strcasecmp(val, "off") == 0) ? 0 : atoi(val);
                if (v < 0) v = 0;
                if (v > 65535) v = 65535;
                out->keepalive = v;
            }
        }
    }

    if (!have_priv)     { set_err(err, err_size, "PrivateKey manquante dans [Interface]"); goto fail; }
    if (!have_addr)     { set_err(err, err_size, "Address (IPv4) manquante dans [Interface]"); goto fail; }
    if (!have_pub)      { set_err(err, err_size, "PublicKey manquante dans [Peer]"); goto fail; }
    if (!have_endpoint) { set_err(err, err_size, "Endpoint manquant dans [Peer]"); goto fail; }
    if (out->allowed_count == 0) {
        set_err(err, err_size, "AllowedIPs (IPv4) manquant dans [Peer]");
        goto fail;
    }
    return 0;

fail:
    nb_wg_conf_wipe(out);
    return -1;
}

int nb_wg_conf_load(const char *path, NbWgConf *out, char *err, size_t err_size) {
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (err && err_size) snprintf(err, err_size, "fichier introuvable: %s", path);
        return -1;
    }
    static char buf[16 * 1024];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    int r = nb_wg_conf_parse(buf, n, out, err, err_size);
    // The file holds a private key: do not leave a copy in static storage.
    volatile char *p = buf;
    for (size_t i = 0; i < sizeof(buf); i++) p[i] = 0;
    return r;
}

void nb_wg_conf_wipe(NbWgConf *conf) {
    if (!conf) return;
    volatile uint8_t *p = (volatile uint8_t *)conf;
    for (size_t i = 0; i < sizeof(*conf); i++) p[i] = 0;
}
