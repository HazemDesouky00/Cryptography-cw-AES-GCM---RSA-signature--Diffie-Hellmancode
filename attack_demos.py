# attack_demos.py - Milestone 3 "Attack & Remediation" evidence
# Run:   python attack_demos.py      (after setup_pki.py; no server/client needed)
#
# We play the attacker "Mallory" against the REAL client_code.py and server_code.py
# functions. Instead of a network, client, server and Mallory are joined with
# socket.socketpair() - two sockets already connected to each other, like a
# cable. Everything else (handshake, AES-GCM, signatures, checks) is the real code.
#
#   Attack 1  MITM on Diffie-Hellman
#             1a. the maths, with the small Appendix A numbers (p = 23)
#             1b. WITHOUT signatures: Mallory reads the transaction
#             1c. WITH our signed handshake: the client detects Mallory
#             1d. Mallory sends her OWN certificate: rejected by the CA check
#   Attack 2  Tampering with a transaction   -> GCM tag check fails
#   Attack 3  Replaying a transaction        -> sequence number check fails
#   Attack 4  Forged sender (wrong RSA key)  -> signature check fails

import socket
import threading
import time
import secrets

import client_code                      # the real mobile app code
import server_code                      # the real bank server code
from my_net import send_msg, recv_msg
from my_dh import generate_keypair as dh_keypair, compute_shared_secret, derive_session_key
from my_gcm import gcm_encrypt, gcm_decrypt
from my_pki import (generate_rsa_key, sign, canonical_bytes, make_ca_certificate,
                    make_certificate, cert_to_pem)


def title(text):
    print("\n" + "=" * 72)
    print(text)
    print("=" * 72)


def pause():
    time.sleep(0.3)                     # lets the server thread print before we continue


# ---------------------------------------------------------------------------
# ATTACK 1a - the maths of MITM, using the Appendix A numbers
# ---------------------------------------------------------------------------
title("ATTACK 1a: MITM on unauthenticated DH - the maths (p = 23, g = 5)")
p, g = 23, 5
a, b, m = 6, 15, 13                     # Alice's, Bob's and Mallory's private keys
A, B, M = pow(g, a, p), pow(g, b, p), pow(g, m, p)
print(f"Alice sends A = {g}^{a} mod {p} = {A}   -> Mallory intercepts it")
print(f"Bob   sends B = {g}^{b} mod {p} = {B}  -> Mallory intercepts it")
print(f"Mallory sends her own M = {g}^{m} mod {p} = {M} to BOTH of them")
k_alice = pow(M, a, p)                  # Alice thinks this is shared with Bob
k_bob = pow(M, b, p)                    # Bob thinks this is shared with Alice
k_mallory_alice = pow(A, m, p)
k_mallory_bob = pow(B, m, p)
print(f"Alice computes  M^a mod p = {M}^{a} mod {p} = {k_alice}")
print(f"Mallory computes A^m mod p = {A}^{m} mod {p} = {k_mallory_alice}   (same as Alice!)")
print(f"Bob computes    M^b mod p = {M}^{b} mod {p} = {k_bob}")
print(f"Mallory computes B^m mod p = {B}^{m} mod {p} = {k_mallory_bob}   (same as Bob!)")
print(f"RESULT: Mallory shares key {k_alice} with Alice and key {k_bob} with Bob.")
print("        Alice and Bob do NOT share a key with each other, but cannot tell.")


# ---------------------------------------------------------------------------
# ATTACK 1b - real-size MITM when DH is NOT signed (the Milestone 3 flaw)
# ---------------------------------------------------------------------------
title("ATTACK 1b: MITM on UNSIGNED DH (2048-bit) - Mallory reads the transaction")
c_priv, c_pub = dh_keypair()            # client
s_priv, s_pub = dh_keypair()            # server
m1_priv, m1_pub = dh_keypair()          # Mallory's value sent to the client
m2_priv, m2_pub = dh_keypair()          # Mallory's value sent to the server
salt = secrets.token_bytes(32)
# Nothing proves who sent which DH value, so each side accepts Mallory's:
key_client = derive_session_key(compute_shared_secret(c_priv, m1_pub), salt)
key_server = derive_session_key(compute_shared_secret(s_priv, m2_pub), salt)
key_m_client = derive_session_key(compute_shared_secret(m1_priv, c_pub), salt)
key_m_server = derive_session_key(compute_shared_secret(m2_priv, s_pub), salt)
print("Client's key :", key_client.hex()[:32], "...")
print("Mallory's key with client:", key_m_client.hex()[:32], "...  match:", key_client == key_m_client)
print("Server's key :", key_server.hex()[:32], "...")
print("Mallory's key with server:", key_m_server.hex()[:32], "...  match:", key_server == key_m_server)

nonce = (1).to_bytes(12, "big")
ct, tag = gcm_encrypt(key_client, nonce, b"TRANSFER 250 EGP TO ACCOUNT 2")
stolen = gcm_decrypt(key_m_client, nonce, ct, tag)
print("Client encrypts:  TRANSFER 250 EGP TO ACCOUNT 2")
print("Mallory decrypts:", stolen.decode())
changed = b"TRANSFER 9999 EGP TO ACCOUNT 66"
ct2, tag2 = gcm_encrypt(key_m_server, nonce, changed)
print("Mallory re-encrypts a CHANGED transaction for the server:",
      gcm_decrypt(key_server, nonce, ct2, tag2).decode())
print("RESULT: ATTACK SUCCEEDS. Encryption alone is useless if the key exchange")
print("        is not authenticated.")


# ---------------------------------------------------------------------------
# ATTACK 1c - the same MITM against OUR signed handshake (real client + server code)
# ---------------------------------------------------------------------------
title("ATTACK 1c: MITM against our SIGNED handshake (real client_code / server_code)")
client_sock, mallory_c = socket.socketpair()      # client  <-> Mallory
mallory_s, server_sock = socket.socketpair()      # Mallory <-> server

def _safe(func, sock):
    try:
        func(sock)
    except Exception as e:
        print("[SERVER] handshake ended:", e)
server_thread = threading.Thread(target=_safe, args=(server_code.handshake, server_sock))
server_thread.start()

def mallory_relay_swapping_dh():
    hello = recv_msg(mallory_c)                          # client hello
    mpriv, mpub = dh_keypair()
    hello["client_dh_public"] = format(mpub, "x")        # swap client's DH value
    send_msg(mallory_s, hello)
    reply = recv_msg(mallory_s)                          # server hello (cert + signature)
    mpriv2, mpub2 = dh_keypair()
    reply["server_dh_public"] = format(mpub2, "x")       # swap server's DH value
    print("[MALLORY] Swapped both DH values, kept the server's certificate and signature")
    send_msg(mallory_c, reply)

threading.Thread(target=mallory_relay_swapping_dh).start()
try:
    client_code.handshake(client_sock)
    print("RESULT: attack NOT detected (this should not happen)")
except ValueError as e:
    print("[CLIENT] ABORTED:", e)
    print("RESULT: ATTACK BLOCKED. The server's RSA signature covers the real DH values,")
    print("        so any swapped value makes the signature check fail.")
server_thread.join()
for s in (client_sock, mallory_c, mallory_s, server_sock):
    s.close()


# ---------------------------------------------------------------------------
# ATTACK 1d - Mallory signs with her OWN key and sends her OWN certificate
# ---------------------------------------------------------------------------
title("ATTACK 1d: Mallory pretends to BE the server (her own key and certificate)")
client_sock, mallory_sock = socket.socketpair()

def fake_server():
    hello = recv_msg(mallory_sock)
    mallory_key = generate_rsa_key()
    fake_ca_key = generate_rsa_key()
    fake_ca = make_ca_certificate(fake_ca_key, "Legacy Bank Root CA")   # same name as the real CA
    fake_cert = make_certificate("Legacy Bank Mainframe", mallory_key.public_key(), fake_ca, fake_ca_key)
    mpriv, mpub = dh_keypair()
    nonce_s = secrets.token_bytes(32)
    transcript = canonical_bytes({
        "client_id": hello["client_id"], "client_nonce": hello["client_nonce"],
        "client_dh_public": hello["client_dh_public"],
        "server_nonce": nonce_s.hex(), "server_dh_public": format(mpub, "x")})
    send_msg(mallory_sock, {"type": "server_hello", "server_cert": cert_to_pem(fake_cert),
                            "server_nonce": nonce_s.hex(), "server_dh_public": format(mpub, "x"),
                            "signature": sign(mallory_key, transcript).hex()})
    print("[MALLORY] Sent a valid-looking signature + certificate from her fake 'Legacy Bank Root CA'")

threading.Thread(target=fake_server).start()
try:
    client_code.handshake(client_sock)
    print("RESULT: attack NOT detected (this should not happen)")
except ValueError as e:
    print("[CLIENT] ABORTED:", e)
    print("RESULT: ATTACK BLOCKED. Only the pre-installed CA root can vouch for the server,")
    print("        and Mallory does not have the real CA's private key.")
client_sock.close()
mallory_sock.close()


# ---------------------------------------------------------------------------
# ATTACKS 2-4 - against real sessions (real handshake + real server checks)
# ---------------------------------------------------------------------------
def build_message(key, seq, text, signing_key):
    """Builds a transaction message exactly like client_code.send_transaction,
    but returns it instead of sending, so the attacker can copy or change it."""
    payload = {"client_id": client_code.CLIENT_ID, "seq": seq,
               "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"), "transaction": text}
    signature = sign(signing_key, canonical_bytes(payload))
    plaintext = canonical_bytes({"payload": payload, "signature": signature.hex()})
    aad = canonical_bytes({"client_id": client_code.CLIENT_ID, "seq": seq})
    ciphertext, tag = gcm_encrypt(key, seq.to_bytes(12, "big"), plaintext, aad)
    return {"type": "data", "seq": seq, "ciphertext": ciphertext.hex(), "tag": tag.hex()}


title("SETUP for attacks 2-3: real handshake between client_code and server_code")
client_sock, server_sock = socket.socketpair()

def real_server():
    client_id, key = server_code.handshake(server_sock)
    server_code.handle_transactions(server_sock, client_id, key)

server_thread = threading.Thread(target=real_server)
server_thread.start()
session_key = client_code.handshake(client_sock)
pause()

genuine = build_message(session_key, 1, "TRANSFER 250 EGP TO ACCOUNT 2", client_code.client_private_key)
print("\n--- Normal transaction (seq=1) ---")
send_msg(client_sock, genuine)
pause()

title("ATTACK 2: Tampering - Mallory flips one bit of the client's next message in transit")
message_2 = build_message(session_key, 2, "TRANSFER 100 EGP TO ACCOUNT 5", client_code.client_private_key)
tampered = dict(message_2)
ct = bytearray(bytes.fromhex(tampered["ciphertext"]))
ct[100] ^= 0x01                                   # Mallory changes one bit in the middle
tampered["ciphertext"] = ct.hex()
send_msg(client_sock, tampered)
pause()
print("RESULT: ATTACK BLOCKED by the AES-GCM authentication tag.")

title("ATTACK 3: Replay - Mallory resends the recorded seq=1 transaction")
send_msg(client_sock, genuine)                    # exact copy of a VALID earlier message
pause()
print("RESULT: ATTACK BLOCKED. The message is genuine, but seq=1 was already used.")

print("\n--- The client's real message 2 (untouched) still gets through ---")
send_msg(client_sock, message_2)
pause()

client_sock.close()                               # ends this session
server_thread.join()
server_sock.close()

title("ATTACK 4: Forged sender - Mallory opens HER OWN session as 'mobile_client_001'")
# The handshake only uses public information (the CA root certificate), so Mallory
# can complete one and get a valid session key. What she does NOT have is the
# client's RSA private key, so she signs the transaction with her own key.
mallory_sock, server_sock = socket.socketpair()
server_thread = threading.Thread(target=real_server)
server_thread.start()
mallory_session_key = client_code.handshake(mallory_sock)
pause()
mallory_key = generate_rsa_key()
forged = build_message(mallory_session_key, 1, "TRANSFER 5000 EGP TO ACCOUNT 66", mallory_key)
print("[MALLORY] Sending a transaction signed with her own RSA key")
send_msg(mallory_sock, forged)
pause()
print("RESULT: ATTACK BLOCKED. The encryption and tag are valid (she has a session key),")
print("        but only the real client's private key matches the truststore public key.")
mallory_sock.close()
server_thread.join()
server_sock.close()

title("SUMMARY")
print("1b. MITM on unsigned DH        -> SUCCEEDS (shows why M2-style DH is unsafe)")
print("1c. MITM on signed DH          -> BLOCKED (server RSA signature, PKI)")
print("1d. Fake server certificate    -> BLOCKED (CA root certificate check)")
print("2.  Tampered ciphertext        -> BLOCKED (AES-GCM tag)")
print("3.  Replayed transaction       -> BLOCKED (sequence number in the AAD)")
print("4.  Forged sender              -> BLOCKED (client RSA signature + truststore)")