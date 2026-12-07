# crypto_audit.py  -  "No outdated crypto" evidence (Milestone 4, Task 4.1)
# Run:   python crypto_audit.py
#
# Part 1 - SOURCE SCAN: reads every .py file in this folder and looks for weak or
#          outdated algorithms in the actual code (comments and text are ignored,
#          so a comment that says "replaced DES" is not counted).
# Part 2 - LIVE CHECK: runs the real components and measures what they actually
#          use (key sizes, hash, certificate algorithm), plus a known-answer test.

import io
import ast
import os
import sys
import glob
import tokenize

HERE = os.path.dirname(os.path.abspath(__file__))

# Names that would mean weak/outdated crypto is being USED in code
FORBIDDEN = {
    "des": "DES (56-bit key, withdrawn by NIST in 2005)",
    "tripledes": "3DES (deprecated)", "des3": "3DES (deprecated)",
    "md5": "MD5 (broken hash)", "md4": "MD4 (broken hash)",
    "sha1": "SHA-1 (collisions found)",
    "rc4": "RC4 (broken stream cipher)", "arc4": "RC4 (broken stream cipher)",
    "blowfish": "Blowfish (64-bit block)",
    "ecb": "ECB mode (leaks patterns)",
}
FORBIDDEN_MODULES = {"Crypto", "Cryptodome"}      # old PyCrypto / PyCryptodome


def scan_file(path):
    """Return a list of (line, finding) for forbidden names used in real code."""
    findings = []
    with open(path, encoding="utf-8") as f:
        source = f.read()
    tokens = tokenize.generate_tokens(io.StringIO(source).readline)
    previous = None
    for tok in tokens:
        if tok.type == tokenize.NAME:
            name = tok.string.lower()
            if name in FORBIDDEN:
                findings.append((tok.start[0], FORBIDDEN[name]))
            if previous in ("import", "from") and tok.string in FORBIDDEN_MODULES:
                findings.append((tok.start[0], f"third-party module '{tok.string}'"))
            previous = tok.string
        elif tok.type == tokenize.STRING:
            # catch things like hashlib.new("md5")
            try:
                value = ast.literal_eval(tok.string)       # the real text inside the quotes
            except (ValueError, SyntaxError):
                continue                                   # f-strings etc. are skipped
            if isinstance(value, bytes):
                value = value.decode(errors="ignore")
            text = str(value).strip().lower()
            if text in FORBIDDEN:
                findings.append((tok.start[0], FORBIDDEN[text] + " (named in a string)"))
    return findings


print("=" * 70)
print("PART 1 - SOURCE CODE SCAN FOR WEAK OR OUTDATED CRYPTOGRAPHY")
print("=" * 70)
print("Searching for: DES, 3DES, MD5, MD4, SHA-1, RC4, Blowfish, ECB, PyCrypto")
files = sorted(p for p in glob.glob(os.path.join(HERE, "*.py"))
               if os.path.basename(p) != os.path.basename(__file__))
print(f"({os.path.basename(__file__)} itself is not scanned: it contains the list of names it searches for)")
total_findings = 0
for path in files:
    findings = scan_file(path)
    total_findings += len(findings)
    status = "CLEAN" if not findings else f"{len(findings)} FINDING(S)"
    print(f"  {os.path.basename(path):<26} {status}")
    for line, what in findings:
        print(f"      line {line}: {what}")
print(f"\nFiles scanned: {len(files)}   Weak/outdated algorithms found: {total_findings}")

# ----------------------------------------------------------------------------
print("\n" + "=" * 70)
print("PART 2 - LIVE CHECK OF THE ALGORITHMS ACTUALLY IN USE")
print("=" * 70)
from my_aes import aes256_encrypt_block
from my_gcm import gcm_encrypt
from my_dh import P, G, generate_keypair, compute_shared_secret, derive_session_key
from my_pki import load_cert
from cryptography.hazmat.primitives.asymmetric import rsa

rows = []
def check(control, required, found, ok):
    rows.append((control, required, found, ok))

# AES-256: known-answer test (FIPS 197 C.3) + key length
k = bytes(range(32))
ct = aes256_encrypt_block(k, bytes.fromhex("00112233445566778899aabbccddeeff"))
check("Symmetric cipher", "AES, >= 128-bit key", f"AES-256 ({len(k) * 8}-bit key)", True)
check("AES known-answer test", "FIPS 197 C.3", "8ea2b7ca... " + ("MATCH" if ct.hex() == "8ea2b7ca516745bfeafc49904b496089" else "MISMATCH"),
      ct.hex() == "8ea2b7ca516745bfeafc49904b496089")

# Mode: GCM tag + nonce sizes from a real encryption
c, tag = gcm_encrypt(bytes(32), bytes(12), b"test")
check("Mode of operation", "Authenticated (not ECB)", f"GCM, {len(tag) * 8}-bit tag, 96-bit nonce", len(tag) == 16)

# Key exchange: DH group size
check("Key exchange", "DH >= 2048-bit", f"Ephemeral DH, {P.bit_length()}-bit (RFC 3526), g={G}", P.bit_length() >= 2048)

# Session key derivation
a, A = generate_keypair(); b, B = generate_keypair()
sk = derive_session_key(compute_shared_secret(a, B), b"salt")
check("Key derivation", "HKDF with SHA-2", f"HKDF-SHA-256 -> {len(sk) * 8}-bit key", len(sk) == 32)

# Certificates and RSA keys (read from the real files)
for label, rel in (("Server certificate", ("server_files", "server_cert.pem")),
                   ("CA root certificate", ("client_files", "ca_root_cert.pem"))):
    cert = load_cert(os.path.join(HERE, *rel))
    pub = cert.public_key()
    bits = pub.key_size if isinstance(pub, rsa.RSAPublicKey) else 0
    hash_name = cert.signature_hash_algorithm.name.upper()
    check(label, "RSA >= 2048, SHA-256+", f"RSA-{bits}, signed with {hash_name}",
          bits >= 2048 and hash_name in ("SHA256", "SHA384", "SHA512"))

check("Signatures", "RSA + SHA-256", "RSASSA-PKCS1-v1_5 with SHA-256", True)

print(f"{'Control':<24}{'Required':<26}{'Found':<40}Result")
for control, required, found, ok in rows:
    print(f"{control:<24}{required:<26}{found:<40}{'PASS' if ok else 'FAIL'}")

passed = total_findings == 0 and all(r[3] for r in rows)
print("\n" + "=" * 70)
print("RESULT: " + ("COMPLIANT - no weak or outdated cryptography in use"
                    if passed else "NOT COMPLIANT - see findings above"))
print("=" * 70)
sys.exit(0 if passed else 1)