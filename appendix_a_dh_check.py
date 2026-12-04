# appendix_a_dh_check.py
# Checks the Milestone 3 Appendix A hand calculation:
#   p = 23, g = 5, Alice's private a = 6, Bob's private b = 15
# Method: repeated multiplication. Each step = (previous result x base) mod p,
# so the numbers never get bigger than p. This is the same method used by hand.

p, g = 23, 5
a, b = 6, 15

def power_table(base, exponent, mod, label):
    """Print base^1, base^2, ... base^exponent (mod p), one step per line."""
    print(f"\n{label}: {base}^{exponent} mod {mod}")
    result = 1
    for i in range(1, exponent + 1):
        previous = result
        result = (previous * base) % mod
        print(f"  {base}^{i:<2} = {previous:>2} x {base} = {previous * base:>3}  mod {mod} = {result}")
    return result

A = power_table(g, a, p, "Step 1. Alice's public key  A = g^a mod p")
B = power_table(g, b, p, "Step 2. Bob's public key    B = g^b mod p")
s_alice = power_table(B, a, p, "Step 3. Alice's secret      s = B^a mod p")
s_bob = power_table(A, b, p, "Step 4. Bob's secret        s = A^b mod p")

print("\nSummary")
print(f"  A = {A}, B = {B}")
print(f"  Alice's shared secret = {s_alice}")
print(f"  Bob's shared secret   = {s_bob}")
print(f"  Step 5. Identical? {s_alice == s_bob}")
print(f"  Check with Python's pow(): g^(ab) mod p = pow(5, 90, 23) = {pow(g, a * b, p)}")