# m4_client_code.py  -  "Mobile app" (Milestone 4)
# Run SECOND (after m4_server_code.py):
#   python m4_client_code.py               type transactions yourself ('quit' to end)
#   python m4_client_code.py --demo        sends 8 transactions automatically (long session)
#   python m4_client_code.py --demo --no-rotate   misbehaving client that never rotates
#                                                 (shows the server enforcing the policy)
#
# Same as the Milestone 3 client, plus KEY ROTATION (Task 4.2): after
# MAX_MESSAGES_PER_KEY transactions, or MAX_KEY_AGE_SECONDS, the client runs a
# new signed ephemeral DH exchange in the same session and destroys the old key.

import os
import sys
import time
import socket
import secrets
import hashlib
from my_net import send_msg, recv_msg
from my_dh import generate_keypair as dh_keypair, compute_shared_secret, derive_session_key
from my_pki import (sign, verify, canonical_bytes, check_certificate, load_cert,
                    load_private_key, cert_from_pem, common_name)
from my_gcm import gcm_encrypt

HOST, PORT = "127.0.0.1", 5000
CLIENT_ID = "mobile_client_001"
SERVER_NAME = "Legacy Bank Mainframe"
HERE = os.path.dirname(os.path.abspath(__file__))

# Key rotation policy (must match the server)
MAX_MESSAGES_PER_KEY = 3
MAX_KEY_AGE_SECONDS = 60

ca_root_cert = load_cert(os.path.join(HERE, "client_files", "ca_root_cert.pem"))
client_private_key = load_private_key(os.path.join(HERE, "client_files", "client_private_key.pem"))

DEMO_TRANSACTIONS = [
    "TRANSFER 250 EGP TO ACCOUNT 2", "TRANSFER 100 EGP TO ACCOUNT 5",
    "TRANSFER 75 EGP TO ACCOUNT 9", "TRANSFER 1200 EGP TO ACCOUNT 3",
    "TRANSFER 40 EGP TO ACCOUNT 7", "TRANSFER 500 EGP TO ACCOUNT 2",
    "TRANSFER 60 EGP TO ACCOUNT 4", "TRANSFER 300 EGP TO ACCOUNT 8",
]


def fingerprint(key):
    return hashlib.sha256(key).hexdigest()[:16]


def key_exchange(sock, epoch, seq=None, old_key=None):
    """Client side of one signed ephemeral DH exchange. Returns the new AES key.
    epoch 1 = first handshake. epoch > 1 = rotation, authenticated with the old key."""
    a, client_dh_public = dh_keypair()                 # fresh private value for THIS key only
    client_nonce = secrets.token_bytes(32)
    hello = {"client_id": CLIENT_ID, "epoch": epoch,
             "client_nonce": client_nonce.hex(), "client_dh_public": format(client_dh_public, "x")}
    if old_key is None:
        send_msg(sock, {"type": "client_hello", "hello": hello})
    else:
        # Prove the rotation request comes from the current session (GCM tag, empty plaintext)
        aad = canonical_bytes({"type": "rekey", "seq": seq, "hello": hello})
        _, tag = gcm_encrypt(old_key, seq.to_bytes(12, "big"), b"", aad)
        send_msg(sock, {"type": "rekey", "seq": seq, "hello": hello, "tag": tag.hex()})

    reply = recv_msg(sock)
    if reply is None:
        raise ValueError("Server closed the connection")
    server_public_key = check_certificate(cert_from_pem(reply["server_cert"]), ca_root_cert, SERVER_NAME)
    transcript = canonical_bytes({**hello, "server_nonce": reply["server_nonce"],
                                  "server_dh_public": reply["server_dh_public"]})
    if not verify(server_public_key, transcript, bytes.fromhex(reply["signature"])):
        raise ValueError("Server's DH signature is INVALID - possible man-in-the-middle!")

    shared = compute_shared_secret(a, int(reply["server_dh_public"], 16))
    key = derive_session_key(shared, salt=client_nonce + bytes.fromhex(reply["server_nonce"]),
                             info=b"LegacyBank AES-256-GCM key epoch %d" % epoch)
    del a, shared                                       # ephemeral values destroyed
    return key


def send_transaction(sock, key, epoch, seq, text):
    payload = {"client_id": CLIENT_ID, "seq": seq,
               "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), "transaction": text}
    signature = sign(client_private_key, canonical_bytes(payload))
    plaintext = canonical_bytes({"payload": payload, "signature": signature.hex()})
    aad = canonical_bytes({"client_id": CLIENT_ID, "seq": seq, "epoch": epoch})
    ciphertext, tag = gcm_encrypt(key, seq.to_bytes(12, "big"), plaintext, aad)
    send_msg(sock, {"type": "data", "seq": seq, "ciphertext": ciphertext.hex(), "tag": tag.hex()})


def main():
    demo = "--demo" in sys.argv
    rotate = "--no-rotate" not in sys.argv

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((HOST, PORT))
    print(f"Connected to bank server {HOST}:{PORT}")
    print(f"Key rotation policy: new key every {MAX_MESSAGES_PER_KEY} transactions "
          f"or {MAX_KEY_AGE_SECONDS} s" + ("" if rotate else "   [ROTATION DISABLED - test mode]"))

    epoch = 1
    key = key_exchange(sock, epoch)
    key_born, used, seq = time.time(), 0, 1
    print(f"[HANDSHAKE] Server certificate + signature verified. "
          f"Key epoch {epoch} established (fingerprint {fingerprint(key)})")

    queue = list(DEMO_TRANSACTIONS) if demo else None
    while True:
        if demo:
            if not queue:
                break
            text = queue.pop(0)
            time.sleep(0.5)
        else:
            text = input("\nEnter transaction (or 'quit'): ").strip()
            if text.lower() == "quit":
                break
            if not text:
                continue

        # ---------- Key rotation check BEFORE sending ----------
        age = time.time() - key_born
        if rotate and (used >= MAX_MESSAGES_PER_KEY or age >= MAX_KEY_AGE_SECONDS):
            reason = (f"{used} transactions sent" if used >= MAX_MESSAGES_PER_KEY
                      else f"key is {age:.0f} s old")
            old_fp = fingerprint(key)
            new_key = key_exchange(sock, epoch + 1, seq, key)
            seq += 1                                     # the rotation request used one seq
            key = None                                   # old key destroyed
            key, epoch, key_born, used = new_key, epoch + 1, time.time(), 0
            print(f"\n[KEY ROTATION] Reason: {reason} | epoch {epoch - 1} -> {epoch} | "
                  f"old key {old_fp} DESTROYED | new key {fingerprint(key)}")
            print(f"               (new signed DH exchange; the rotation request used seq={seq - 1})")

        try:
            send_transaction(sock, key, epoch, seq, text)
        except OSError:
            print(f"\n[SERVER CLOSED THE SESSION] seq={seq} was not delivered "
                  "(the server enforces key rotation)")
            break
        used += 1
        print(f"[SENT] seq={seq} epoch={epoch} key={fingerprint(key)} ({used} on this key): {text}")
        seq += 1

    key = None
    time.sleep(0.5)
    sock.close()
    print("\nSession closed.")


if __name__ == "__main__":
    main()