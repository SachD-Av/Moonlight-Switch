# wg-switch

In-app **WireGuard** client library for Nintendo Switch homebrew. The console
has no system VPN and no TUN device, so the tunnel runs inside the
application:

```
app → 127.0.0.1 (TCP/UDP proxy)
    → embedded lwIP (NO_SYS=1, guarded by one mutex)
    → WireGuard (wg-nx, ARM NEON)
    → UDP to the Endpoint of a standard WireGuard configuration
```

Part of [SachD-Av/Moonlight-Switch](https://github.com/SachD-Av/Moonlight-Switch)
("moonlight-wg"), used to stream from a PC behind a plain WireGuard server (PiVPN...).

## Origin

Derived from jmpangilinan's `netbird-switch` proof of concept. Everything
specific to NetBird (management login, signal, WebSocket relay, peer sync) has
been removed; what remains is the WireGuard engine glue, the lwIP stack and
the local proxy, plus a static configuration mode.

## Configuration

Standard wg-quick format, see `examples/wg0.conf.example`. Supported keys:
`PrivateKey`, `Address` (first IPv4), `MTU`, `PublicKey`, `PresharedKey`,
`Endpoint` (IPv4 or host name), `AllowedIPs` (IPv4, up to 16 entries),
`PersistentKeepalive`. `DNS` is accepted and ignored (hosts are reached by
IP), IPv6 entries are skipped, only the first `[Peer]` is used.

## API

```c
#include "wg_switch.h"

char err[256];
// NULL = sdmc:/config/moonlight-wireguard/wg0.conf, then
//        sdmc:/switch/Moonlight-Switch/wg0.conf
if (wgs_init_from_file(NULL, err, sizeof(err)) == 0) {
    wgs_proxy_start("192.168.1.50", 47989);   // any IP inside AllowedIPs
    wgs_proxy_start_udp("192.168.1.50");
    // ... connect to 127.0.0.1, call wgs_poll() every frame ...
}
wgs_shutdown();
```

See `include/wg_switch.h` for the full API.

## Build

Vendored in Moonlight-Switch (`extern/wg-switch`); lwIP is the
`library/wg-nx/library/lwip` submodule. With devkitPro (devkitA64 + libnx):

```bash
make -C extern/wg-switch/library/wg-nx
make -C extern/wg-switch libwgswitch.a handle_full.o
```

Link order: `handle_full.o` first (it overrides newlib's fd table handling
to survive concurrent socket I/O), then `libwgswitch.a`, then `-lnx`.

## Tests

`tests/host/run.sh [long]` builds the real wg-nx sources on a desktop
(arm64 macOS/Linux) and runs them against an independent WireGuard responder
written in Python. See `tests/host/README.md`.

## Limits

IPv4 only, one remote host at a time through the proxy, fixed Sunshine port
set, no DNS inside the tunnel. Never commit a real configuration file.
