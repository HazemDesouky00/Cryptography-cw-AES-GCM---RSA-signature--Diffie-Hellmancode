# test_gcm.py - checks my_gcm.py against the official GCM test vectors
# Source: McGrew and Viega (2005) "The Galois/Counter Mode of Operation (GCM)",
#         Appendix B, Test Cases 13-16 (the 256-bit key cases).
from my_gcm import gcm_encrypt, gcm_decrypt

results = []

def check(name, got, expected):
    ok = got == expected
    print(f"{'PASS' if ok else 'FAIL'}  {name}")
    if expected:
        print(f"      expected {expected}")
        print(f"      got      {got}")
    return ok

K15 = bytes.fromhex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
IV15 = bytes.fromhex("cafebabefacedbaddecaf888")
P15 = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                    "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
C15 = ("522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
       "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad")
A16 = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")

# (name, key, nonce, plaintext, aad, expected ciphertext, expected tag)
vectors = [
    ("Test Case 13 (empty message)", bytes(32), bytes(12), b"", b"",
     "", "530f8afbc74536b9a963b4f1c4cb738b"),
    ("Test Case 14 (one zero block)", bytes(32), bytes(12), bytes(16), b"",
     "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
    ("Test Case 15 (4 blocks)", K15, IV15, P15, b"",
     C15, "b094dac5d93471bdec1a502270e3cc6c"),
    ("Test Case 16 (60 bytes + AAD)", K15, IV15, P15[:60], A16,
     C15[:120], "76fc6ece0f4e1768cddf8853bb2d551b"),
]

print("=== 1. Official test vectors ===")
for name, k, iv, p, a, exp_c, exp_t in vectors:
    c, t = gcm_encrypt(k, iv, p, a)
    results.append(check(name + " ciphertext", c.hex(), exp_c))
    results.append(check(name + " tag", t.hex(), exp_t))
    results.append(check(name + " decrypts back", gcm_decrypt(k, iv, c, t, a) == p, True))

print("\n=== 2. Tamper test: flip ONE bit of the ciphertext ===")
c, t = gcm_encrypt(K15, IV15, P15, A16)
tampered = bytes([c[0] ^ 0x01]) + c[1:]
try:
    gcm_decrypt(K15, IV15, tampered, t, A16)
    results.append(check("tampered message rejected", False, True))
except ValueError as e:
    print("      server says:", e)
    results.append(check("tampered message rejected", True, True))

print("\n=== 3. Tamper test: change the AAD (e.g. the message counter) ===")
try:
    gcm_decrypt(K15, IV15, c, t, b"changed counter")
    results.append(check("changed AAD rejected", False, True))
except ValueError as e:
    print("      server says:", e)
    results.append(check("changed AAD rejected", True, True))

print("\n=== 4. Pattern test: the M2 ECB demo message ===")
# In M2 (DES-ECB), "TRANSFERTRANSFER" gave block 1 = block 2.
# In GCM each block is XORed with a DIFFERENT keystream, so they differ.
msg = b"TRANSFERTRANSFERTRANSFERTRANSFER"     # two identical 16-byte blocks
c, t = gcm_encrypt(K15, IV15, msg)
print("      block 1:", c[:16].hex())
print("      block 2:", c[16:].hex())
results.append(check("identical plaintext blocks -> different ciphertext", c[:16] != c[16:], True))

print("\nALL PASSED" if all(results) else "\nSOME TESTS FAILED")