#!/usr/bin/env python3
"""Independent WireGuard responder (Noise IKpsk2) used to test the wg-nx
initiator on a desktop host. Written from the protocol specification with
the `cryptography` package; shares no code with wg-nx.

Echoes every data packet back with its payload reversed. With --amnesia N it
forgets its session after N data packets (simulates a server restart) so the
client's dead-peer detection can be observed.
"""
import argparse, base64, hashlib, hmac, os, socket, struct, sys, time
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives import serialization

CONSTRUCTION = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
IDENTIFIER = b"WireGuard v1 zx2c4 Jason@zx2c4.com"
LABEL_MAC1 = b"mac1----"

def H(*parts): return hashlib.blake2s(b"".join(parts), digest_size=32).digest()
def MAC(key, data): return hashlib.blake2s(data, key=key, digest_size=16).digest()
def HMAC(key, data): return hmac.new(key, data, hashlib.blake2s).digest()
def KDF(key, data, n):
    t0 = HMAC(key, data); out = []; prev = b""
    for i in range(1, n + 1):
        prev = HMAC(t0, prev + bytes([i])); out.append(prev)
    return out
def nonce(counter): return b"\x00" * 4 + struct.pack("<Q", counter)
def raw(pub): return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--keyfile", required=True, help="server private key, client public key, psk (base64 lines)")
    ap.add_argument("--amnesia", type=int, default=0)
    a = ap.parse_args()
    lines = open(a.keyfile).read().split()
    s_priv = X25519PrivateKey.from_private_bytes(base64.b64decode(lines[0]))
    s_pub = raw(s_priv.public_key())
    c_pub = base64.b64decode(lines[1])
    psk = base64.b64decode(lines[2]) if len(lines) > 2 else b"\x00" * 32

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", a.port))
    sess = None; handshakes = 0; data_count = 0; last_ts = b""; forgot = False
    print("responder ready", flush=True)
    while True:
        pkt, addr = sock.recvfrom(4096)
        t = pkt[0]
        if t == 1 and len(pkt) == 148:
            sender = pkt[4:8]; e_i = pkt[8:40]; enc_static = pkt[40:88]; enc_ts = pkt[88:116]; mac1 = pkt[116:132]
            if not hmac.compare_digest(MAC(H(LABEL_MAC1, s_pub), pkt[:116]), mac1):
                print("bad mac1", flush=True); continue
            C = H(CONSTRUCTION); h = H(H(C, IDENTIFIER), s_pub)
            (C,) = KDF(C, e_i, 1); h = H(h, e_i)
            C, k = KDF(C, s_priv.exchange(X25519PublicKey.from_public_bytes(e_i)), 2)
            try: static = ChaCha20Poly1305(k).decrypt(nonce(0), enc_static, h)
            except Exception: print("bad static", flush=True); continue
            h = H(h, enc_static)
            if static != c_pub: print("unknown peer", flush=True); continue
            C, k = KDF(C, s_priv.exchange(X25519PublicKey.from_public_bytes(static)), 2)
            try: ts = ChaCha20Poly1305(k).decrypt(nonce(0), enc_ts, h)
            except Exception: print("bad timestamp", flush=True); continue
            h = H(h, enc_ts)
            if ts <= last_ts: print("replayed init", flush=True); continue
            last_ts = ts
            e_r = X25519PrivateKey.generate(); e_r_pub = raw(e_r.public_key())
            my_index = os.urandom(4)
            (C,) = KDF(C, e_r_pub, 1); h = H(h, e_r_pub)
            (C,) = KDF(C, e_r.exchange(X25519PublicKey.from_public_bytes(e_i)), 1)
            (C,) = KDF(C, e_r.exchange(X25519PublicKey.from_public_bytes(static)), 1)
            C, tau, k = KDF(C, psk, 3); h = H(h, tau)
            empty = ChaCha20Poly1305(k).encrypt(nonce(0), b"", h); h = H(h, empty)
            msg = b"\x02\x00\x00\x00" + my_index + sender + e_r_pub + empty
            msg += MAC(H(LABEL_MAC1, static), msg) + b"\x00" * 16
            recv_key, send_key = KDF(C, b"", 2)
            sess = dict(recv=recv_key, send=send_key, mine=my_index, theirs=sender, ctr=0, seen=set())
            handshakes += 1; forgot = False
            sock.sendto(msg, addr)
            print(f"handshake #{handshakes} ok", flush=True)
        elif t == 4 and len(pkt) >= 32:
            if sess is None or pkt[4:8] != sess["mine"]:
                continue  # unknown session: stay silent like a real server
            ctr = struct.unpack("<Q", pkt[8:16])[0]
            try: plain = ChaCha20Poly1305(sess["recv"]).decrypt(nonce(ctr), pkt[16:], b"")
            except Exception: print("bad transport", flush=True); continue
            if ctr in sess["seen"]: continue
            sess["seen"].add(ctr)
            if not plain:
                print("keepalive", flush=True); continue
            data_count += 1
            if plain.startswith(b"STREAM"):
                # Stream scenario: for `secs` seconds, a 60 fps "video" of
                # `burst` full-size packets per frame plus one small "audio"
                # packet every 5 ms, like a Sunshine session. Each packet is a
                # minimal IPv4/UDP datagram (source port = stream) carrying a
                # sequence number and the send time (ns).
                _, secs, burst = plain.split(b":")
                secs = int(secs); burst = int(burst)
                def dgram(sport, seq, size):
                    body = struct.pack("<IQ", seq, time.time_ns()).ljust(size - 28, b"\x00")
                    ip = bytes([0x45, 0, (size >> 8) & 255, size & 255, 0, 0, 0, 0, 64, 17, 0, 0,
                                192, 168, 1, 52, 10, 4, 196, 5])
                    udp = struct.pack(">HHHH", sport, sport, size - 20, 0)
                    return ip + udp + body
                def send(p):
                    out = b"\x04\x00\x00\x00" + sess["theirs"] + struct.pack("<Q", sess["ctr"])
                    out += ChaCha20Poly1305(sess["send"]).encrypt(nonce(sess["ctr"]), p, b"")
                    sess["ctr"] += 1
                    sock.sendto(out, addr)
                start = time.monotonic(); aseq = vseq = 0; next_a = next_v = 0.0
                while True:
                    now = time.monotonic() - start
                    if now >= secs: break
                    if now >= next_v:
                        for _ in range(burst):
                            send(dgram(47998, vseq, 1052)); vseq += 1
                        next_v += 1 / 60
                    if now >= next_a:
                        send(dgram(48000, aseq, 228)); aseq += 1
                        next_a += 0.005
                    time.sleep(0.0005)
                send(dgram(48000, 0xFFFFFFFF, 228))
                print(f"stream done: {aseq} audio, {vseq} video", flush=True)
                continue
            if a.amnesia and data_count == a.amnesia and not forgot:
                print("amnesia: dropping session", flush=True)
                sess = None; forgot = True; continue
            out = b"\x04\x00\x00\x00" + sess["theirs"] + struct.pack("<Q", sess["ctr"])
            out += ChaCha20Poly1305(sess["send"]).encrypt(nonce(sess["ctr"]), plain[::-1], b"")
            sess["ctr"] += 1
            sock.sendto(out, addr)

if __name__ == "__main__":
    main()
