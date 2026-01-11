import math
from cipher import (
    caesar_decrypt,
    affine_decrypt,
    vigenere_decrypt
)

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# =========================
# CAESAR BRUTE FORCE
# =========================
def bruteforce_caesar(ciphertext):
    results = []

    for shift in range(26):
        plain = caesar_decrypt(ciphertext, shift)
        results.append({
            "key": f"shift = {shift}",
            "plaintext": plain
        })

    return results


# =========================
# AFFINE BRUTE FORCE
# =========================
def bruteforce_affine(ciphertext):
    results = []

    for a in range(1, 26):
        if math.gcd(a, 26) != 1:
            continue

        for b in range(26):
            plain = affine_decrypt(ciphertext, a, b)
            if plain:
                results.append({
                    "key": f"a = {a}, b = {b}",
                    "plaintext": plain
                })

    return results


# =========================
# VIGENERE BRUTE FORCE (KEY LENGTH 1–3)
# =========================
def bruteforce_vigenere(ciphertext, max_len=3):
    results = []

    def generate_keys(prefix, length):
        if length == 0:
            yield prefix
        else:
            for c in ALPHABET:
                yield from generate_keys(prefix + c, length - 1)

    for l in range(1, max_len + 1):
        for key in generate_keys("", l):
            plain = vigenere_decrypt(ciphertext, key)
            results.append({
                "key": key,
                "plaintext": plain
            })

    return results
