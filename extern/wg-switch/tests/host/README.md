# Host protocol test (plain WireGuard mode)

`./run.sh` builds the real wg-nx sources for the desktop (arm64 macOS/Linux,
through a tiny `switch.h` shim) and runs them against `wg_responder.py`, an
independent WireGuard responder written from the protocol specification with
Python's `cryptography` package.

- `./run.sh` — config parsing (BOM, CRLF, IPv6 entries skipped), AllowedIPs
  matching, handshake with a preshared key, echo of 6 payload sizes.
- `./run.sh long` — additionally: the responder forgets its session (server
  restart) and the client must recover on its own, then the tunnel is kept
  busy past the 120 s rekey point (~3 minutes).

All keys are generated at run time in a temporary directory.
