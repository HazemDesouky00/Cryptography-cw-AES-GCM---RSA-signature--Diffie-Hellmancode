# my_gcm.py
# AES-256-GCM (Galois/Counter Mode), written from scratch (NIST SP 800-38D).
#
# GCM does two jobs:
#   1. HIDE the data  -> counter mode (CTR): encrypt a counter with AES,
#                        XOR the result with the plaintext.
#   2. SEAL the data  -> GHASH: a 16-byte tag computed over the associated
#                        data (AAD) and the ciphertext. Any change = wrong tag.
#
# Nonce (IV): we only use 12-byte (96-bit) nonces, which NIST recommends.
# A nonce must NEVER be reused with the same key.

import hmac   # standard library; only used for a safe (constant-time) tag comparison
from my_aes import aes256_encrypt_block, key_expansion


# ---------------- Small helpers ----------------
def xor_bytes(a, b):
    """XOR two byte strings (stops at the shorter one)."""
    return bytes(x ^ y for x, y in zip(a, b))


def inc32(block):
    """Add 1 to the LAST 4 bytes of a 16-byte counter block (wraps at 2^32).
    The first 12 bytes (the nonce) never change."""
    counter = int.from_bytes(block[12:], "big")
    counter = (counter + 1) % (2 ** 32)
    return block[:12] + counter.to_bytes(4, "big")


# ---------------- Multiplication in GF(2^128) ----------------
# R is the reduction constant for GCM's field polynomial x^128 + x^7 + x^2 + x + 1
R = 0xE1 << 120


def gf_mult(x, y):
    """Multiply two 128-bit numbers in GCM's field GF(2^128)
    (SP 800-38D, Algorithm 1). 'Add' in this field is XOR.
    GCM reads bits left-to-right: bit 0 is the MOST significant bit."""
    z = 0
    v = y
    for i in range(128):
        # Is bit i of x set? (bit 0 = leftmost bit)
        if (x >> (127 - i)) & 1:
            z = z ^ v
        # Multiply v by 'x' in the field: shift right; if a bit fell off, reduce with R
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v = v >> 1
    return z


# ---------------- GHASH (the tag maker) ----------------
def ghash(h, data):
    """GHASH (SP 800-38D, Algorithm 2).
    data is split into 16-byte blocks. For each block:
        y = (y XOR block) * H     in GF(2^128)
    h is the hash key H as a 128-bit integer."""
    y = 0
    for i in range(0, len(data), 16):
        block = int.from_bytes(data[i:i + 16], "big")
        y = gf_mult(y ^ block, h)
    return y.to_bytes(16, "big")


def pad16(data):
    """Add zero bytes so the length is a multiple of 16 (needed before GHASH)."""
    if len(data) % 16 == 0:
        return data
    return data + bytes(16 - len(data) % 16)


# ---------------- GCTR (counter-mode encryption) ----------------
def gctr(round_keys, counter_block, data):
    """Counter mode (SP 800-38D, Algorithm 3).
    For each 16-byte piece of data: encrypt the counter with AES,
    XOR it with the data, then add 1 to the counter.
    Same function encrypts AND decrypts (XOR twice = original)."""
    out = b""
    cb = counter_block
    for i in range(0, len(data), 16):
        keystream = aes256_encrypt_block(None, cb, round_keys)
        out += xor_bytes(data[i:i + 16], keystream)   # last piece may be shorter
        cb = inc32(cb)
    return out


# ---------------- The tag ----------------
def compute_tag(round_keys, h, j0, aad, ciphertext):
    """Tag = AES(J0) XOR GHASH(AAD || pad || C || pad || len(AAD) || len(C)).
    The lengths are in BITS, 8 bytes each. Including them stops an attacker
    moving bytes between the AAD and the ciphertext."""
    lengths = (len(aad) * 8).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big")
    s = ghash(h, pad16(aad) + pad16(ciphertext) + lengths)
    return gctr(round_keys, j0, s)          # = AES(J0) XOR S


def setup(key, nonce):
    """Work out the values both encrypt and decrypt need."""
    if len(nonce) != 12:
        raise ValueError("This implementation only accepts 12-byte nonces")
    round_keys = key_expansion(key)
    # H = AES(key, 16 zero bytes) -> the GHASH key
    h = int.from_bytes(aes256_encrypt_block(None, bytes(16), round_keys), "big")
    # J0 = nonce || 00 00 00 01  (pre-counter block; used for the tag)
    j0 = nonce + b"\x00\x00\x00\x01"
    return round_keys, h, j0


# ---------------- Public functions ----------------
def gcm_encrypt(key, nonce, plaintext, aad=b""):
    """Encrypt and seal. Returns (ciphertext, 16-byte tag).
    aad = associated data: authenticated (sealed) but NOT encrypted,
    e.g. a message counter that the receiver needs to read."""
    round_keys, h, j0 = setup(key, nonce)
    ciphertext = gctr(round_keys, inc32(j0), plaintext)   # data starts at counter 2
    tag = compute_tag(round_keys, h, j0, aad, ciphertext)
    return ciphertext, tag


def gcm_decrypt(key, nonce, ciphertext, tag, aad=b""):
    """Check the seal FIRST, then decrypt.
    If the tag is wrong, raise an error and return nothing."""
    round_keys, h, j0 = setup(key, nonce)
    expected_tag = compute_tag(round_keys, h, j0, aad, ciphertext)
    # compare_digest takes the same time whether the first or last byte differs,
    # so an attacker can't guess the tag byte by byte from timing.
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("GCM tag check FAILED: message was changed or wrong key")
    return gctr(round_keys, inc32(j0), ciphertext)