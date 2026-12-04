# my_aes.py
# AES-256 block cipher, written from scratch (FIPS 197).
# Only the ENCRYPT direction is needed: GCM mode uses AES encryption
# for both encrypting and decrypting (it encrypts a counter, then XORs).
#
# AES-256 facts: block = 16 bytes (128 bits), key = 32 bytes (256 bits),
# 14 rounds, 15 round keys of 16 bytes each.

# ---------------- S-box (FIPS 197, Table 4) ----------------
# Each byte is replaced by SBOX[byte]. This is the only non-linear step,
# like the S-boxes in DES.
SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

# Round constants used in the key schedule (FIPS 197, section 5.2).
# AES-256 only needs the first 7.
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]


# ---------------- Helper: multiply by 2 in GF(2^8) ----------------
def xtime(b):
    """Multiply a byte by 2 in AES's finite field GF(2^8).
    Shift left by 1. If the top bit fell off, XOR with 0x1B
    (this is reducing by the AES polynomial x^8 + x^4 + x^3 + x + 1)."""
    b = b << 1
    if b & 0x100:          # the top bit overflowed past 8 bits
        b = b ^ 0x11B      # 0x11B = the polynomial, keeps the result in 8 bits
    return b


# ---------------- The four round steps ----------------
# The 16-byte state is a 4x4 grid stored COLUMN by column:
#   state[0..3] = column 0, state[4..7] = column 1, and so on.
#   So the byte at row r, column c is state[r + 4*c].

def sub_bytes(state):
    """Step 1: replace every byte using the S-box."""
    return [SBOX[b] for b in state]


def shift_rows(state):
    """Step 2: row r is rotated left by r positions.
    Row 0 stays, row 1 moves 1, row 2 moves 2, row 3 moves 3."""
    new = [0] * 16
    for r in range(4):
        for c in range(4):
            new[r + 4 * c] = state[r + 4 * ((c + r) % 4)]
    return new


def mix_columns(state):
    """Step 3: mix each column's 4 bytes together.
    Each new byte = (2 x a) XOR (3 x b) XOR c XOR d, rotating which byte is which.
    3 x b is computed as (2 x b) XOR b."""
    new = []
    for c in range(4):
        a0, a1, a2, a3 = state[4 * c: 4 * c + 4]
        new.append(xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3)
        new.append(a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3)
        new.append(a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3))
        new.append((xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3))
    return new


def add_round_key(state, round_key):
    """Step 4: XOR the state with this round's 16-byte key."""
    return [s ^ k for s, k in zip(state, round_key)]


# ---------------- Key expansion (AES-256) ----------------
def key_expansion(key):
    """Turn the 32-byte key into 15 round keys of 16 bytes each.
    Works in 4-byte 'words'. The key gives the first 8 words;
    we make 60 words in total (15 round keys x 4 words)."""
    if len(key) != 32:
        raise ValueError("AES-256 needs a 32-byte key")

    words = [list(key[4 * i: 4 * i + 4]) for i in range(8)]

    for i in range(8, 60):
        temp = words[i - 1][:]
        if i % 8 == 0:
            temp = temp[1:] + temp[:1]                 # RotWord: rotate left 1 byte
            temp = [SBOX[b] for b in temp]             # SubWord: S-box each byte
            temp[0] = temp[0] ^ RCON[i // 8 - 1]       # XOR the round constant
        elif i % 8 == 4:
            temp = [SBOX[b] for b in temp]             # extra SubWord, AES-256 only
        words.append([w ^ t for w, t in zip(words[i - 8], temp)])

    # Group every 4 words into one 16-byte round key
    round_keys = []
    for r in range(15):
        rk = []
        for w in words[4 * r: 4 * r + 4]:
            rk += w
        round_keys.append(rk)
    return round_keys


# ---------------- Encrypt one block ----------------
def aes256_encrypt_block(key, block, round_keys=None):
    """Encrypt one 16-byte block with AES-256.
    round_keys can be passed in so we don't re-expand the key every block."""
    if len(block) != 16:
        raise ValueError("AES block must be 16 bytes")
    if round_keys is None:
        round_keys = key_expansion(key)

    state = list(block)
    state = add_round_key(state, round_keys[0])        # initial key XOR

    for rnd in range(1, 14):                           # rounds 1 to 13: all 4 steps
        state = sub_bytes(state)
        state = shift_rows(state)
        state = mix_columns(state)
        state = add_round_key(state, round_keys[rnd])

    state = sub_bytes(state)                           # round 14: no MixColumns
    state = shift_rows(state)
    state = add_round_key(state, round_keys[14])

    return bytes(state)