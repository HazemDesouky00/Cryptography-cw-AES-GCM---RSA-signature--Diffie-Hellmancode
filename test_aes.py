# test_aes.py - checks my_aes.py against official NIST test vectors
from my_aes import aes256_encrypt_block, key_expansion

def check(name, got, expected):
    ok = got == expected
    print(f"{'PASS' if ok else 'FAIL'}  {name}")
    print(f"      expected {expected}")
    print(f"      got      {got}")
    return ok

results = []

# Test 1: FIPS 197 (original 2001 edition), Appendix C.3 (AES-256 example).
# The 2023 update moved these example vectors to the NIST website.
key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
pt  = bytes.fromhex("00112233445566778899aabbccddeeff")
results.append(check("FIPS 197 (2001) C.3 ciphertext", aes256_encrypt_block(key, pt).hex(),
                     "8ea2b7ca516745bfeafc49904b496089"))

# Test 2: FIPS 197 (2001 and 2023 editions), Appendix A.3 (key expansion for a 256-bit key)
key2 = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
rk = key_expansion(key2)
results.append(check("FIPS 197 A.3 word w[8]",  bytes(rk[2][0:4]).hex(),  "9ba35411"))
results.append(check("FIPS 197 A.3 word w[59]", bytes(rk[14][12:16]).hex(), "706c631e"))

# Test 3: NIST SP 800-38A, F.1.5 (ECB-AES256, block 1) - same key as A.3
pt3 = bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")
results.append(check("SP 800-38A F.1.5 block 1", aes256_encrypt_block(key2, pt3).hex(),
                     "f3eed1bdb5d2a03c064b5a7e3db181f8"))

print("\nALL PASSED" if all(results) else "\nSOME TESTS FAILED")