# test_pki.py - checks the PKI: the real certificate is accepted, fakes are rejected,
# and RSA signatures work. Run setup_pki.py first.
import os
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from my_pki import (load_cert, load_private_key, generate_rsa_key, make_ca_certificate,
                    make_certificate, check_certificate, sign, verify, _name)

HERE = os.path.dirname(os.path.abspath(__file__))
ca_cert = load_cert(os.path.join(HERE, "client_files", "ca_root_cert.pem"))
ca_key = load_private_key(os.path.join(HERE, "ca_files", "ca_private_key.pem"))
server_cert = load_cert(os.path.join(HERE, "server_files", "server_cert.pem"))
SERVER = "Legacy Bank Mainframe"
results = []

def expect_pass(name, cert):
    try:
        check_certificate(cert, ca_cert, SERVER)
        print(f"PASS  {name}: accepted")
        results.append(True)
    except ValueError as e:
        print(f"FAIL  {name}: wrongly rejected ({e})")
        results.append(False)

def expect_reject(name, cert):
    try:
        check_certificate(cert, ca_cert, SERVER)
        print(f"FAIL  {name}: wrongly accepted")
        results.append(False)
    except ValueError as e:
        print(f"PASS  {name}: rejected -> {e}")
        results.append(True)

print("=== Certificates ===")
# 1. The genuine server certificate
expect_pass("Genuine server certificate", server_cert)

# 2. Attacker edits the certificate: changes one byte of the server's public key inside it
der = bytearray(server_cert.public_bytes(serialization.Encoding.DER))
key_bytes = server_cert.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)
pos = der.find(key_bytes) + len(key_bytes) // 2     # a byte in the middle of the public key
der[pos] ^= 0x01
expect_reject("Certificate with modified public key", x509.load_der_x509_certificate(bytes(der)))

# 3. Attacker makes a fake CA with the SAME name and issues a certificate with it
attacker_key = generate_rsa_key()
fake_ca_cert = make_ca_certificate(attacker_key, "Legacy Bank Root CA")
fake = make_certificate(SERVER, attacker_key.public_key(), fake_ca_cert, attacker_key)
expect_reject("Certificate signed by a fake CA (same name)", fake)

# 4. A real CA certificate, but for a different server name
other = make_certificate("Evil Server", attacker_key.public_key(), ca_cert, ca_key)
expect_reject("Genuine CA, but wrong server name", other)

# 5. An expired certificate (validity ended yesterday)
past = datetime.now(timezone.utc) - timedelta(days=30)
expired = (x509.CertificateBuilder()
           .subject_name(_name(SERVER)).issuer_name(ca_cert.subject)
           .public_key(attacker_key.public_key()).serial_number(x509.random_serial_number())
           .not_valid_before(past).not_valid_after(past + timedelta(days=29))
           .sign(ca_key, hashes.SHA256()))
expect_reject("Expired certificate", expired)

print("\n=== RSA signatures ===")
key = generate_rsa_key()
msg = b"TRANSFER 250 EGP TO ACCOUNT 2"
sig = sign(key, msg)
for name, ok, expected in [
    ("genuine signature accepted", verify(key.public_key(), msg, sig), True),
    ("changed message rejected", verify(key.public_key(), b"TRANSFER 950 EGP TO ACCOUNT 2", sig), False),
    ("signature by a DIFFERENT key rejected", verify(attacker_key.public_key(), msg, sig), False),
]:
    print(f"{'PASS' if ok == expected else 'FAIL'}  {name}")
    results.append(ok == expected)

print("\nALL PASSED" if all(results) else "\nSOME TESTS FAILED")