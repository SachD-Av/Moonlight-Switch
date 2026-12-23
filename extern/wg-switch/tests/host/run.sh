#!/bin/sh
# Host protocol test for the plain WireGuard mode (macOS/Linux arm64).
#   ./run.sh         quick: config parsing, AllowedIPs, handshake (with PSK), echo
#   ./run.sh long    + dead-peer recovery and a rekey past 120 s (~3 min)
# Needs: cc, python3 with the `cryptography` package. All keys are generated
# on the fly in a temporary directory and deleted afterwards.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
WG="$ROOT/library/wg-nx"
TMP=$(mktemp -d)
trap 'kill $RPID 2>/dev/null; rm -rf "$TMP"' EXIT
PORT=$((20000 + $$ % 20000))

python3 - "$TMP" "$PORT" <<'PY'
import base64, os, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization
def gen():
    k = X25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(priv).decode(), base64.b64encode(pub).decode()
tmp, port = sys.argv[1], sys.argv[2]
sp, spub = gen(); cp, cpub = gen(); psk = base64.b64encode(os.urandom(32)).decode()
open(f"{tmp}/server.keys", "w").write(f"{sp}\n{cpub}\n{psk}\n")
open(f"{tmp}/wg0.conf", "w").write(f"""﻿# test config (CRLF + BOM on purpose)\r
[Interface]\r
PrivateKey = {cp}\r
Address = 10.4.196.5/24, fd00::5/64\r
DNS = 10.4.196.1, 1.1.1.1\r
MTU = 1400\r
\r
[Peer]\r
PublicKey = {spub}\r
PresharedKey = {psk}\r
Endpoint = 127.0.0.1:{port}\r
AllowedIPs = 10.4.196.0/24, 192.168.1.0/24, fd00::/64\r
PersistentKeepalive = 25\r
""")
PY

cc -O1 -g -w -include "$HERE/shim/neon_clang_fix.h" -o "$TMP/wgtest" -I"$HERE/shim" -I"$ROOT/include" -I"$WG/include" -I"$WG/src" -I"$WG/library/crypto" \
   "$HERE/wg_static_test.c" "$ROOT/source/wg_conf.c" "$ROOT/source/wg_classify.c" \
   "$WG/src/wireguard.c" "$WG/src/wg_noise.c" "$WG/src/wg_crypto.c" "$WG/src/wg_counter.c" \
   "$WG/src/wg_thread.c" "$WG/src/platform_switch.c" "$WG/src/blake2s_neon.c" \
   "$WG/src/wg_chacha20_neon.c" "$WG/src/wg_poly1305_neon.c" \
   "$WG/library/crypto/monocypher.c" "$WG/library/crypto/blake2s.c" -lpthread

AMN=0; [ "$1" = "long" ] && AMN=12
python3 "$HERE/wg_responder.py" --port "$PORT" --keyfile "$TMP/server.keys" --amnesia "$AMN" > "$TMP/responder.log" 2>&1 &
RPID=$!
sleep 1
"$TMP/wgtest" "$TMP/wg0.conf" $1 2>"$TMP/client.err"; RC=$?
echo "--- responder: $(grep -c 'handshake #' "$TMP/responder.log") handshake(s), $(grep -c keepalive "$TMP/responder.log") keepalive(s), $(grep -c -e bad -e replayed -e unknown "$TMP/responder.log") rejected"
[ $RC -ne 0 ] && { echo "--- client stderr (tail)"; tail -15 "$TMP/client.err"; echo "--- responder log (tail)"; tail -8 "$TMP/responder.log"; }
exit $RC
