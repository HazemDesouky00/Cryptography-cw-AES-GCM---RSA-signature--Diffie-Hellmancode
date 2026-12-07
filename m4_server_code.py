# m4_server_code.py  -  "Bank mainframe" (Milestone 4)
# Run FIRST:   python m4_server_code.py
#
# Same as the Milestone 3 server (signed ephemeral DH, AES-256-GCM, client
# signatures), plus two Milestone 4 controls:
#   Task 4.2  KEY ROTATION: a session key may protect at most MAX_MESSAGES_PER_KEY
#             transactions or live MAX_KEY_AGE_SECONDS. After that the client must
#             run a new signed DH exchange; old-key messages are REJECTED.
#   Task 4.3  INTEGRITY LOG: every accepted transaction is written to a
#             hash-chained, RSA-signed log (see my_log.py).

import os
import json
import time
import socket
import secrets
import hashlib
from my_net import send_msg, recv_msg
from my_dh import generate_keypair as dh_keypair, compute_shared_secret, derive_session_key
from my_pki import (sign, verify, load_json, canonical_bytes, load_cert,
                    load_private_key, cert_to_pem, public_key_from_pem)
from my_gcm import gcm_decrypt
from m4_my_log import append_entry

HOST, PORT = "127.0.0.1", 5000
HERE = os.path.dirname(os.path.abspath(__file__))

# Key rotation policy (must match the client)
MAX_MESSAGES_PER_KEY = 3
MAX_KEY_AGE_SECONDS = 60
GRACE_SECONDS = 5                      # small allowance for network delay

server_cert = load_cert(os.path.join(HERE, "server_files", "server_cert.pem"))
server_private_key = load_private_key(os.path.join(HERE, "server_files", "server_private_key.pem"))
truststore = load_json(os.path.join(HERE, "server_files", "truststore.json"))


def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16]


def key_exchange(conn, hello, epoch):
    """Server side of one signed ephemeral DH exchange. Returns the new AES key."""
    if hello.get("epoch") != epoch:
        raise ValueError(f"Unexpected key epoch {hello.get('epoch')}, expected {epoch}")
    client_nonce = bytes.fromhex(hello["client_nonce"])
    client_dh_public = int(hello["client_dh_public"], 16)

    b, server_dh_public = dh_keypair()               # fresh private value for THIS key only
    server_nonce = secrets.token_bytes(32)
    transcript = canonical_bytes({**hello,
                                  "server_nonce": server_nonce.hex(),
                                  "server_dh_public": format(server_dh_public, "x")})
    send_msg(conn, {"type": "server_hello",
                    "server_cert": cert_to_pem(server_cert),
                    "server_nonce": server_nonce.hex(),
                    "server_dh_public": format(server_dh_public, "x"),
                    "signature": sign(server_private_key, transcript).hex()})

    shared = compute_shared_secret(b, client_dh_public)
    key = derive_session_key(shared, salt=client_nonce + server_nonce,
                             info=b"LegacyBank AES-256-GCM key epoch %d" % epoch)
    del b, shared                                     # ephemeral values destroyed
    return key


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)
    print(f"Server listening on {HOST}:{PORT} ...")
    print(f"Key rotation policy: new key every {MAX_MESSAGES_PER_KEY} transactions "
          f"or {MAX_KEY_AGE_SECONDS} s, whichever comes first")
    conn, addr = server.accept()
    print(f"Connection from {addr}")

    try:
        # ---------- Initial handshake (key epoch 1) ----------
        first = recv_msg(conn)
        hello = first["hello"]
        client_id = hello["client_id"]
        if client_id not in truststore:
            raise ValueError(f"Unknown client '{client_id}'")
        client_public_key = public_key_from_pem(truststore[client_id])
        epoch = 1
        key = key_exchange(conn, hello, epoch)
        key_born, used = time.time(), 0
        print(f"[HANDSHAKE] Key epoch {epoch} established (fingerprint {fingerprint(key)})")

        expected_seq = 1
        while True:
            msg = recv_msg(conn)
            if msg is None:
                print("[SESSION] Client disconnected")
                break
            seq = msg["seq"]
            if seq != expected_seq:
                print(f"[REJECTED] seq={seq}: wrong sequence number (expected {expected_seq})")
                continue

            # ---------- Key rotation request ----------
            if msg["type"] == "rekey":
                # The request is authenticated with the CURRENT key (GCM tag, empty plaintext)
                aad = canonical_bytes({"type": "rekey", "seq": seq, "hello": msg["hello"]})
                try:
                    gcm_decrypt(key, seq.to_bytes(12, "big"), b"", bytes.fromhex(msg["tag"]), aad)
                except ValueError:
                    print(f"[REJECTED] seq={seq}: rotation request not authenticated")
                    continue
                old_fp = fingerprint(key)
                new_key = key_exchange(conn, msg["hello"], epoch + 1)
                key = None                                    # old key destroyed
                key, epoch, key_born, used = new_key, epoch + 1, time.time(), 0
                expected_seq += 1
                print(f"\n[KEY ROTATION] Epoch {epoch - 1} -> {epoch} | old key {old_fp} DESTROYED "
                      f"| new key {fingerprint(key)}")
                continue

            # ---------- Transaction ----------
            age = time.time() - key_born
            if used >= MAX_MESSAGES_PER_KEY or age > MAX_KEY_AGE_SECONDS + GRACE_SECONDS:
                print(f"[REJECTED] seq={seq}: key epoch {epoch} has EXPIRED "
                      f"({used} messages, {age:.0f} s) - key rotation required")
                print("[SESSION TERMINATED] Client did not rotate its key. Connection closed.")
                break

            aad = canonical_bytes({"client_id": client_id, "seq": seq, "epoch": epoch})
            try:
                plaintext = gcm_decrypt(key, seq.to_bytes(12, "big"),
                                        bytes.fromhex(msg["ciphertext"]), bytes.fromhex(msg["tag"]), aad)
            except ValueError as e:
                print(f"[REJECTED] seq={seq}: {e}")
                continue
            inner = json.loads(plaintext.decode())
            payload, signature = inner["payload"], bytes.fromhex(inner["signature"])
            if payload["client_id"] != client_id or payload["seq"] != seq:
                print(f"[REJECTED] seq={seq}: payload does not match this session")
                continue
            if not verify(client_public_key, canonical_bytes(payload), signature):
                print(f"[REJECTED] seq={seq}: transaction signature INVALID")
                continue

            expected_seq += 1
            used += 1
            index, h = append_entry(server_private_key, {
                "client_id": client_id, "seq": seq, "transaction": payload["transaction"],
                "client_timestamp": payload["timestamp"], "key_epoch": epoch,
                "key_fingerprint": fingerprint(key)})
            print(f"[ACCEPTED] seq={seq} epoch={epoch} key={fingerprint(key)} "
                  f"({used}/{MAX_MESSAGES_PER_KEY}): {payload['transaction']}")
            print(f"           [LOG] entry #{index} written, hash {h[:16]}..., signed by server")
    except ValueError as e:
        print(f"[HANDSHAKE FAILED] {e}")
    finally:
        key = None
        conn.close()
        server.close()


if __name__ == "__main__":
    main()