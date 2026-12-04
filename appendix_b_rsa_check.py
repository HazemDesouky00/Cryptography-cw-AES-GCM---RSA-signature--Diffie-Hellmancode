# appendix_b_rsa_check.py
# Checks the Milestone 3 Appendix B hand calculation (RSA digital signature):
#   Public key  (e = 17,   n = 3233)
#   Private key (d = 2753, n = 3233)
#   Message hash H(m) = 123
# Method: square-and-multiply. Write the exponent in binary and go bit by bit:
#   always SQUARE the result; if the bit is 1, also MULTIPLY by the base.
#   Take mod n after every step so the numbers stay small.

e, d, n = 17, 2753, 3233
h = 123


def square_and_multiply(base, exponent, mod, label):
    print(f"\n{label}: {base}^{exponent} mod {mod}")
    print(f"  exponent {exponent} in binary = {bin(exponent)[2:]}")
    print(f"  {'step':<5}{'bit':<5}{'square (result^2 mod n)':<34}{'multiply (if bit = 1)'}")
    result = 1
    for i, bit in enumerate(bin(exponent)[2:], start=1):
        squared = (result * result) % mod
        sq_text = f"{result}^2 = {result * result} mod {mod} = {squared}"
        result = squared
        if bit == "1":
            mul_text = f"{result} x {base} = {result * base} mod {mod} = {(result * base) % mod}"
            result = (result * base) % mod
        else:
            mul_text = "-"
        print(f"  {i:<5}{bit:<5}{sq_text:<34}{mul_text}")
    print(f"  => {result}")
    return result


# Step 0: check the key pair is consistent (n = p x q, e x d = 1 mod phi)
p, q = 61, 53
phi = (p - 1) * (q - 1)
print("Step 0. Key check")
print(f"  n = {p} x {q} = {p * q}")
print(f"  phi(n) = ({p}-1) x ({q}-1) = {phi}")
print(f"  e x d mod phi = {e} x {d} mod {phi} = {e * d} mod {phi} = {(e * d) % phi}  (must be 1)")

# Step 1: SIGN with the private key: s = H(m)^d mod n
s = square_and_multiply(h, d, n, "Step 1. Sign     s = H(m)^d mod n")

# Step 2: VERIFY with the public key: v = s^e mod n
v = square_and_multiply(s, e, n, "Step 2. Verify   v = s^e mod n")

print("\nSummary")
print(f"  Signature s = {s}")
print(f"  Verification s^e mod n = {v}")
print(f"  Step 3. v == H(m)?  {v} == {h}  ->  {'VALID signature' if v == h else 'INVALID'}")
print(f"  Check with Python's pow(): pow({h}, {d}, {n}) = {pow(h, d, n)}, pow({s}, {e}, {n}) = {pow(s, e, n)}")