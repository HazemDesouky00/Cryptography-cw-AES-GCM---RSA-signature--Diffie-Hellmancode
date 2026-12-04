# my_pki.py
# PKI (Public Key Infrastructure) for Legacy Bank, using the 'cryptography' library.
# (The module leader allowed a library for the PKI part only.
#  AES-256, GCM and Diffie-Hellman are implemented from scratch in the other files.)
#
#   RSA-2048 key pairs         -> generate_rsa_key()
#   RSA signatures             -> sign() / verify()   (PKCS#1 v1.5 + SHA-256)
#   X.509 certificates         -> make_ca_certificate(), make_certificate()
#   Certificate checking       -> check_certificate()
#
# Install once:   pip install cryptography

import json
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature


# ======================= RSA =======================

def generate_rsa_key():
    """New RSA-2048 key pair (public exponent 65537). The public key is inside it."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def sign(private_key, data):
    """RSA signature over 'data': SHA-256 hash, PKCS#1 v1.5 padding, private key."""
    return private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())


def verify(public_key, data, signature):
    """True if 'signature' is a valid signature of 'data' by this public key."""
    try:
        public_key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ======================= X.509 certificates =======================

def _name(common_name):
    """An X.509 name, e.g. CN=Legacy Bank Mainframe, O=Legacy Bank."""
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Legacy Bank"),
    ])


def make_ca_certificate(ca_key, ca_name, days_valid=3650):
    """Root CA certificate. 'Self-signed': the CA signs its own certificate,
    so subject = issuer. Clients trust it because it is pre-installed."""
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(ca_name))
        .issuer_name(_name(ca_name))                       # self-signed
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())                     # RSA + SHA-256 signature
    )


def make_certificate(subject_name, subject_public_key, ca_cert, ca_key, days_valid=365):
    """Certificate saying 'this public key belongs to subject_name', signed by the CA."""
    now = datetime.now(timezone.utc)
    return (
        x509.CertificateBuilder()
        .subject_name(_name(subject_name))
        .issuer_name(ca_cert.subject)                      # who vouches for it
        .public_key(subject_public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=days_valid))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )


def common_name(cert):
    return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def check_certificate(cert, ca_cert, expected_subject):
    """Check a certificate against the trusted CA root certificate.
    Returns the subject's public key if ALL checks pass, otherwise raises ValueError."""
    # 1. Was it issued by OUR trusted CA?
    if cert.issuer != ca_cert.subject:
        raise ValueError(f"Certificate issued by unknown CA: {cert.issuer.rfc4514_string()}")

    # 2. Is the CA's signature on it genuine? (detects any edit, or a fake CA)
    #    The CA signed the 'to-be-signed' part of the certificate (tbs_certificate_bytes).
    try:
        ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                    padding.PKCS1v15(), cert.signature_hash_algorithm)
    except InvalidSignature:
        raise ValueError("Certificate signature is INVALID (forged or modified)")

    # 3. Is it for the party we expect to be talking to?
    if common_name(cert) != expected_subject:
        raise ValueError(f"Certificate is for '{common_name(cert)}', expected '{expected_subject}'")

    # 4. Is it in date?
    now = datetime.now(timezone.utc)
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        raise ValueError("Certificate is expired or not yet valid")

    return cert.public_key()


# ======================= Saving / loading (PEM files) =======================
# PEM = the standard text format for keys and certificates ("-----BEGIN ...-----").
# Note: private keys are saved unencrypted to keep the demo simple. In production
# they would be password-protected or kept in a hardware security module (HSM).

def save_private_key(path, key):
    with open(path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))


def load_private_key(path):
    with open(path, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def public_key_to_pem(public_key):
    return public_key.public_bytes(serialization.Encoding.PEM,
                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def public_key_from_pem(text):
    return serialization.load_pem_public_key(text.encode())


def cert_to_pem(cert):
    """Certificate -> text (used to save it, and to send it over the socket)."""
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def cert_from_pem(text):
    return x509.load_pem_x509_certificate(text.encode())


def save_cert(path, cert):
    with open(path, "w") as f:
        f.write(cert_to_pem(cert))


def load_cert(path):
    with open(path) as f:
        return cert_from_pem(f.read())


# ======================= JSON helpers (used by client and server) =======================

def canonical_bytes(data):
    """Turn a dict into bytes in ONE fixed way (sorted keys, no spaces).
    Signer and verifier must sign/check exactly the same bytes."""
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def save_json(path, data):
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


def load_json(path):
    with open(path) as f:
        return json.load(f)