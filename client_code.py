# client_code.py  -  "Mobile app" (Milestone 3)
# Run SECOND (after the server):   python client_code.py
#
# What changed since Milestone 2:
#   M2: hardcoded key b"12345678", DES-ECB, sent only the ciphertext.
#   M3: 1. Signed ephemeral DH handshake: the client CHECKS the server's
#          certificate and signature before trusting the key  -> stops MITM
#       2. Every transaction is signed with the client's RSA private key
#       3. Then encrypted with AES-256-GCM using the fresh session key

import os
import socket
import secrets
import hashlib
import time
from my_net import send_msg, recv_msg
from my_dh import generate_keypair as dh_keypair, compute_shared_secret, derive_session_key
from my_pki import (sign, verify, canonical_bytes, check_certificate, load_cert,
                    load_private_key, cert_from_pem, common_name)   # PKI = library
from my_gcm import gcm_encrypt

HOST, PORT = "127.0.0.1", 5000
CLIENT_ID = "mobile_client_001"
SERVER_NAME = "Legacy Bank Mainframe"
HERE = os.path.dirname(os.path.abspath(__file__))

# ---- Load the client's long-term files (made by setup_pki.py) ----
ca_root_cert = load_cert(os.path.join(HERE, "client_files", "ca_root_cert.pem"))   # pre-installed trust
client_private_key = load_private_key(os.path.join(HERE, "client_files", "client_private_key.pem"))


def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16]


def handshake(sock):
    """Signed ephemeral DH from the client's side. Returns the session key,
    or raises ValueError if the server cannot prove its identity."""
    # Step 1: NEW DH key pair for this session + a random nonce
    a, client_dh_public = dh_keypair()
    client_nonce = secrets.token_bytes(32)
    send_msg(sock, {
        "type": "client_hello",
        "client_id": CLIENT_ID,
        "client_nonce": client_nonce.hex(),
        "client_dh_public": format(client_dh_public, "x"),
    })
    print("[HANDSHAKE] Sent client hello with DH public value")

    # Step 2: receive the server's certificate + signed DH value
    reply = recv_msg(sock)
    if reply is None:
        raise ValueError("Server closed the connection")

    # Step 3: check the certificate with the pre-installed CA root certificate
    server_cert = cert_from_pem(reply["server_cert"])
    server_public_key = check_certificate(server_cert, ca_root_cert, SERVER_NAME)
    print(f"[HANDSHAKE] Server X.509 certificate valid: '{SERVER_NAME}', signed by '{common_name(ca_root_cert)}'")

    # Step 4: check the server's signature over the whole handshake transcript
    server_nonce = bytes.fromhex(reply["server_nonce"])
    server_dh_public = int(reply["server_dh_public"], 16)
    transcript = canonical_bytes({
        "client_id": CLIENT_ID,
        "client_nonce": client_nonce.hex(),
        "client_dh_public": format(client_dh_public, "x"),
        "server_nonce": server_nonce.hex(),
        "server_dh_public": format(server_dh_public, "x"),
    })
    if not verify(server_public_key, transcript, bytes.fromhex(reply["signature"])):
        raise ValueError("Server's DH signature is INVALID - possible man-in-the-middle!")
    print("[HANDSHAKE] Server's signature on DH value verified -> no MITM")

    # Step 5: ONLY NOW derive the session key
    shared = compute_shared_secret(a, server_dh_public)
    session_key = derive_session_key(shared, salt=client_nonce + server_nonce)
    del a, shared                          # forget the ephemeral secret (forward secrecy)
    print(f"[HANDSHAKE] Session key established (fingerprint {fingerprint(session_key)})")
    return session_key


def send_transaction(sock, session_key, seq, text):
    """Sign the transaction, then encrypt it with AES-256-GCM and send it."""
    # 1. What we sign: who, which message number, when, and what
    payload = {
        "client_id": CLIENT_ID,
        "seq": seq,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "transaction": text,
    }
    signature = sign(client_private_key, canonical_bytes(payload))

    # 2. Encrypt payload + signature together
    plaintext = canonical_bytes({"payload": payload, "signature": signature.hex()})
    nonce = seq.to_bytes(12, "big")                     # unique: seq never repeats in a session
    aad = canonical_bytes({"client_id": CLIENT_ID, "seq": seq})   # sealed, not secret
    ciphertext, tag = gcm_encrypt(session_key, nonce, plaintext, aad)

    # 3. Send only seq (needed by the server), ciphertext and tag
    send_msg(sock, {"type": "data", "seq": seq, "ciphertext": ciphertext.hex(), "tag": tag.hex()})
    print(f"[SENT] seq={seq}  signed by '{CLIENT_ID}', encrypted with AES-256-GCM")
    print(f"       ciphertext={ciphertext.hex()[:64]}...  tag={tag.hex()}")


def main():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print(f"Connected to bank server {HOST}:{PORT}")
    try:
        session_key = handshake(sock)
    except ValueError as e:
        print(f"[ABORTED] {e}")
        sock.close()
        return

    seq = 1
    while True:
        text = input("\nEnter transaction (or 'quit'): ").strip()
        if text.lower() == "quit":
            break
        if not text:
            print("Transaction cannot be empty.")
            continue
        send_transaction(sock, session_key, seq, text)
        seq += 1

    session_key = None              # drop the session key when the session ends
    sock.close()
    print("Session closed.")


if __name__ == "__main__":
    main()