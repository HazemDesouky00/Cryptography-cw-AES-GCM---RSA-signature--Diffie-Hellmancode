# server_code.py  -  "Bank mainframe" (Milestone 3)
# Run FIRST:   python server_code.py
#
# What changed since Milestone 2:
#   M2: hardcoded DES key, DES-ECB, no identity checks.
#   M3: 1. Signed ephemeral DH handshake  -> fresh session key, server proves who it is
#       2. AES-256-GCM                    -> hides patterns + detects tampering
#       3. Client signs every transaction -> server checks it against its truststore
#       4. Sequence numbers in the AAD    -> replayed / reordered messages are rejected

import os
import json
import socket
import secrets
import hashlib
from my_net import send_msg, recv_msg
from my_dh import generate_keypair as dh_keypair, compute_shared_secret, derive_session_key
from my_pki import (sign, verify, load_json, canonical_bytes, load_cert,
                    load_private_key, cert_to_pem, public_key_from_pem)   # PKI = library
from my_gcm import gcm_decrypt

HOST, PORT = "127.0.0.1", 5000
HERE = os.path.dirname(os.path.abspath(__file__))     # folder this script is in

# ---- Load the server's long-term files (made by setup_pki.py) ----
server_cert = load_cert(os.path.join(HERE, "server_files", "server_cert.pem"))
server_private_key = load_private_key(os.path.join(HERE, "server_files", "server_private_key.pem"))
truststore = load_json(os.path.join(HERE, "server_files", "truststore.json"))   # client_id -> public key (PEM text)


def fingerprint(key):
    """Short ID of a key for the log. We never print the key itself."""
    return hashlib.sha256(key).hexdigest()[:16]


def handshake(conn):
    """Signed ephemeral Diffie-Hellman. Returns (client_id, session_key)."""
    # Step 1: receive the client's hello
    hello = recv_msg(conn)
    client_id = hello["client_id"]
    if client_id not in truststore:
        raise ValueError(f"Unknown client '{client_id}' (not in truststore)")
    client_nonce = bytes.fromhex(hello["client_nonce"])
    client_dh_public = int(hello["client_dh_public"], 16)
    print(f"[HANDSHAKE] Client hello from '{client_id}'")

    # Step 2: make a NEW DH key pair for this session only (ephemeral)
    b, server_dh_public = dh_keypair()
    server_nonce = secrets.token_bytes(32)

    # Step 3: sign the handshake transcript (BOTH DH values + BOTH nonces)
    # with the server's RSA private key. The client's values are included so an
    # attacker cannot replay an old signed server message in a new session.
    transcript = canonical_bytes({
        "client_id": client_id,
        "client_nonce": client_nonce.hex(),
        "client_dh_public": format(client_dh_public, "x"),
        "server_nonce": server_nonce.hex(),
        "server_dh_public": format(server_dh_public, "x"),
    })
    signature = sign(server_private_key, transcript)
    send_msg(conn, {
        "type": "server_hello",
        "server_cert": cert_to_pem(server_cert),        # X.509 certificate as PEM text
        "server_nonce": server_nonce.hex(),
        "server_dh_public": format(server_dh_public, "x"),
        "signature": signature.hex(),
    })
    print("[HANDSHAKE] Sent certificate + DH public value signed with server RSA key")

    # Step 4: compute the shared secret and the AES-256 session key
    shared = compute_shared_secret(b, client_dh_public)
    session_key = derive_session_key(shared, salt=client_nonce + server_nonce)
    del b, shared                         # forget the ephemeral secret (forward secrecy)
    print(f"[HANDSHAKE] Session key established (fingerprint {fingerprint(session_key)})")
    return client_id, session_key


def handle_transactions(conn, client_id, session_key):
    """Receive encrypted, signed transactions until the client disconnects."""
    client_public_key = public_key_from_pem(truststore[client_id])
    expected_seq = 1

    while True:
        msg = recv_msg(conn)
        if msg is None:
            print("[SESSION] Client disconnected")
            return
        seq = msg["seq"]
        ciphertext = bytes.fromhex(msg["ciphertext"])
        tag = bytes.fromhex(msg["tag"])
        print(f"\n[RECEIVED] seq={seq}  ciphertext={ciphertext.hex()[:64]}...  ({len(ciphertext)} bytes)")

        # Check 1: sequence number must be the next one (stops replay and reordering)
        if seq != expected_seq:
            print(f"[REJECTED] Wrong sequence number (expected {expected_seq}) - replay or reorder")
            continue

        # Check 2: AES-GCM tag (stops tampering). The nonce is built from seq,
        # and seq is also in the AAD, so changing seq breaks the tag.
        nonce = seq.to_bytes(12, "big")
        aad = canonical_bytes({"client_id": client_id, "seq": seq})
        try:
            plaintext = gcm_decrypt(session_key, nonce, ciphertext, tag, aad)
        except ValueError as e:
            print(f"[REJECTED] {e}")
            continue

        # Check 3: client's RSA signature on the transaction (proves WHO sent it)
        inner = json.loads(plaintext.decode())
        payload = inner["payload"]
        signature = bytes.fromhex(inner["signature"])
        if payload["client_id"] != client_id or payload["seq"] != seq:
            print("[REJECTED] Payload does not match this session")
            continue
        if not verify(client_public_key, canonical_bytes(payload), signature):
            print("[REJECTED] Transaction signature INVALID - sender not verified")
            continue

        expected_seq += 1
        print(f"[VERIFIED] GCM tag OK, signature OK (signed by '{client_id}')")
        print(f"[ACCEPTED] Transaction: {payload['transaction']}  (time {payload['timestamp']})")


def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(1)
    print(f"Server listening on {HOST}:{PORT} ...")

    conn, addr = server.accept()
    print(f"Connection from {addr}")
    try:
        client_id, session_key = handshake(conn)
        handle_transactions(conn, client_id, session_key)
    except ValueError as e:
        print(f"[HANDSHAKE FAILED] {e}")
    finally:
        session_key = None                   # drop the session key when the session ends
        conn.close()
        server.close()


if __name__ == "__main__":
    main()