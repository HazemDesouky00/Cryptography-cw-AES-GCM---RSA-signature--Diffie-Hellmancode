# test_dh.py - checks my_dh.py
from my_dh import (P, G, generate_keypair, compute_shared_secret,
                   check_public_key, hkdf_extract, hkdf, derive_session_key)
import secrets

results = []

def check(name, got, expected):
    ok = got == expected
    print(f"{'PASS' if ok else 'FAIL'}  {name}")
    print(f"      expected {expected}")
    print(f"      got      {got}")
    return ok

print("=== 1. The prime matches the RFC 3526 formula ===")
# floor(2^1918 * pi) computed with Machin's formula: pi = 16*atan(1/5) - 4*atan(1/239)
def pi_times_2_to(bits):
    one = 1 << (bits + 64)                      # 64 extra "guard" bits for accuracy
    def atan_inv(x):
        total = term = one // x
        n, sign = 1, -1
        while term:
            term //= x * x
            n += 2
            total += sign * (term // n)
            sign = -sign
        return total
    return (16 * atan_inv(5) - 4 * atan_inv(239)) >> 64

p_from_formula = 2**2048 - 2**1984 - 1 + 2**64 * (pi_times_2_to(1918) + 124476)
results.append(check("P equals RFC 3526 formula", P == p_from_formula, True))
results.append(check("P is 2048 bits", P.bit_length(), 2048))

print("\n=== 2. RFC 5869 HKDF Test Case 1 (SHA-256) ===")
ikm = bytes([0x0b] * 22)
salt = bytes.fromhex("000102030405060708090a0b0c")
info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
results.append(check("PRK", hkdf_extract(salt, ikm).hex(),
                     "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"))
results.append(check("OKM (42 bytes)", hkdf(ikm, salt, info, 42).hex(),
                     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c"
                     "5db02d56ecc4c5bf34007208d5b887185865"))

print("\n=== 3. Client and server get the SAME key ===")
a, A = generate_keypair()          # client
b, B = generate_keypair()          # server
salt = secrets.token_bytes(32)
k_client = derive_session_key(compute_shared_secret(a, B), salt)
k_server = derive_session_key(compute_shared_secret(b, A), salt)
print("      client key:", k_client.hex())
print("      server key:", k_server.hex())
results.append(check("keys match", k_client == k_server, True))

print("\n=== 4. Ephemeral: a new session gives a DIFFERENT key ===")
a2, A2 = generate_keypair()
b2, B2 = generate_keypair()
k_next = derive_session_key(compute_shared_secret(a2, B2), salt)
print("      session 2 key:", k_next.hex())
results.append(check("session keys differ", k_next != k_client, True))

print("\n=== 5. Bad public keys are rejected ===")
for bad in (0, 1, P - 1, P):
    try:
        check_public_key(bad)
        results.append(check(f"reject {'p-1' if bad == P-1 else 'p' if bad == P else bad}", False, True))
    except ValueError:
        results.append(check(f"reject {'p-1' if bad == P-1 else 'p' if bad == P else bad}", True, True))

print("\nALL PASSED" if all(results) else "\nSOME TESTS FAILED")