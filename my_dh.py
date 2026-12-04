# my_dh.py
# Ephemeral Diffie-Hellman (DHE) key exchange + HKDF key derivation.
#
# DH idea: both sides agree on a public prime p and generator g.
#   Client picks secret a, sends A = g^a mod p
#   Server picks secret b, sends B = g^b mod p
#   Client computes B^a mod p, server computes A^b mod p -> SAME number
#   (both equal g^(ab) mod p). The secret itself is never sent.
# "Ephemeral" = a and b are brand new random numbers EVERY session
# and are thrown away afterwards -> Perfect Forward Secrecy.

import secrets   # standard library: secure random numbers
import hashlib   # standard library: SHA-256
import hmac      # standard library: HMAC (used by HKDF)

# ---------------- The public group: RFC 3526, 2048-bit MODP Group (group 14) ----------------
# p = 2^2048 - 2^1984 - 1 + 2^64 * ( floor(2^1918 * pi) + 124476 )
# p is a "safe prime": (p-1)/2 is also prime. Generator g = 2.
P_HEX = (
    "FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1 29024E08 8A67CC74 "
    "020BBEA6 3B139B22 514A0879 8E3404DD EF9519B3 CD3A431B 302B0A6D F25F1437 "
    "4FE1356D 6D51C245 E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED "
    "EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D C2007CB8 A163BF05 "
    "98DA4836 1C55D39A 69163FA8 FD24CF5F 83655D23 DCA3AD96 1C62F356 208552BB "
    "9ED52907 7096966D 670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B "
    "E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9 DE2BCBF6 95581718 "
    "3995497C EA956AE5 15D22618 98FA0510 15728E5A 8AACAA68 FFFFFFFF FFFFFFFF "
)
P = int(P_HEX.replace(" ", ""), 16)
G = 2


def generate_keypair():
    """Make a fresh ephemeral DH key pair.
    private: random number between 2 and p-2 (kept secret, never sent)
    public : g^private mod p (sent to the other side)"""
    private = secrets.randbelow(P - 3) + 2          # 2 <= private <= p-2
    public = pow(G, private, P)                     # Python's fast modular power
    return private, public


def check_public_key(y):
    """Reject silly public values from the other side.
    1 and p-1 (or anything out of range) would force a guessable shared secret."""
    if not (2 <= y <= P - 2):
        raise ValueError("Invalid DH public key")
    return y


def compute_shared_secret(my_private, their_public):
    """shared = their_public ^ my_private mod p. Both sides get the same number."""
    check_public_key(their_public)
    return pow(their_public, my_private, P)


def int_to_bytes(n):
    """Fixed-length 256-byte form of a number below p (2048 bits = 256 bytes)."""
    return n.to_bytes(256, "big")


# ---------------- HKDF-SHA256 (RFC 5869) ----------------
# The raw DH number is not a good AES key on its own (it is 2048 bits and not
# uniformly random). HKDF squeezes it into a clean 32-byte key.

def hkdf_extract(salt, ikm):
    """Step 1 (extract): PRK = HMAC-SHA256(salt, input key material)."""
    if not salt:
        salt = bytes(32)                             # RFC 5869: default salt = zeros
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, length):
    """Step 2 (expand): T(i) = HMAC(PRK, T(i-1) || info || i); output = T(1)||T(2)..."""
    output = b""
    t = b""
    counter = 1
    while len(output) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        output += t
        counter += 1
    return output[:length]


def hkdf(ikm, salt, info, length=32):
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def derive_session_key(shared_secret, salt, info=b"LegacyBank AES-256-GCM session key"):
    """Turn the DH shared secret into a 32-byte AES-256 key."""
    return hkdf(int_to_bytes(shared_secret), salt, info, 32)