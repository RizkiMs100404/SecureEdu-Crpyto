import numpy as np

ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


# =============================
# Helpers
# =============================
def normalize_text(text):
    return "".join(c for c in text.upper() if c in ALPHABET)


def egcd(a, b):
    if a == 0:
        return b, 0, 1
    g, y, x = egcd(b % a, a)
    return g, x - (b // a) * y, y


def mod_inverse(a, m=26):
    g, x, _ = egcd(a, m)
    if g != 1:
        return None
    return x % m


# =============================
# CAESAR
# =============================
def caesar_encrypt(text, shift):
    result = ""

    for c in text.upper():
        if c in ALPHABET:
            i = (ALPHABET.index(c) + shift) % 26
            result += ALPHABET[i]
        else:
            result += c

    return result


def caesar_decrypt(text, shift):
    return caesar_encrypt(text, -shift)


# =============================
# VIGENERE
# =============================
def vigenere_encrypt(text, key):
    text = text.upper()
    key = key.upper()

    result = ""
    key_index = 0

    for c in text:
        if c in ALPHABET:
            t = ALPHABET.index(c)
            k = ALPHABET.index(key[key_index % len(key)])
            result += ALPHABET[(t + k) % 26]
            key_index += 1
        else:
            result += c

    return result


def vigenere_decrypt(text, key):
    text = text.upper()
    key = key.upper()

    result = ""
    key_index = 0

    for c in text:
        if c in ALPHABET:
            t = ALPHABET.index(c)
            k = ALPHABET.index(key[key_index % len(key)])
            result += ALPHABET[(t - k) % 26]
            key_index += 1
        else:
            result += c

    return result


# =============================
# PLAYFAIR
# =============================
def prepare_playfair_key(key):
    key = key.replace("J", "I").upper()
    seen = set()
    matrix = []

    for c in key + ALPHABET.replace("J", ""):
        if c not in seen:
            seen.add(c)
            matrix.append(c)

    return [matrix[i:i+5] for i in range(0, 25, 5)]


def find_pos(matrix, char):
    for i in range(5):
        for j in range(5):
            if matrix[i][j] == char:
                return i, j


def prepare_playfair_text(text):
    text = text.replace("J", "I").upper()
    text = normalize_text(text)

    pairs = []
    i = 0

    while i < len(text):
        a = text[i]
        b = text[i+1] if i+1 < len(text) else "X"

        if a == b:
            pairs.append(a + "X")
            i += 1
        else:
            pairs.append(a + b)
            i += 2

    if len(pairs[-1]) == 1:
        pairs[-1] += "X"

    return pairs


def playfair_encrypt(text, key):
    matrix = prepare_playfair_key(key)
    pairs = prepare_playfair_text(text)

    result = ""

    for a, b in pairs:
        r1, c1 = find_pos(matrix, a)
        r2, c2 = find_pos(matrix, b)

        if r1 == r2:
            result += matrix[r1][(c1+1)%5]
            result += matrix[r2][(c2+1)%5]

        elif c1 == c2:
            result += matrix[(r1+1)%5][c1]
            result += matrix[(r2+1)%5][c2]

        else:
            result += matrix[r1][c2]
            result += matrix[r2][c1]

    return result


def playfair_decrypt(text, key):
    matrix = prepare_playfair_key(key)
    text = text.upper()

    result = ""

    for i in range(0, len(text), 2):
        a, b = text[i], text[i+1]
        r1, c1 = find_pos(matrix, a)
        r2, c2 = find_pos(matrix, b)

        if r1 == r2:
            result += matrix[r1][(c1-1)%5]
            result += matrix[r2][(c2-1)%5]

        elif c1 == c2:
            result += matrix[(r1-1)%5][c1]
            result += matrix[(r2-1)%5][c2]

        else:
            result += matrix[r1][c2]
            result += matrix[r2][c1]

    return result


# =============================
# AFFINE
# =============================
def affine_encrypt(text, a, b):
    result = ""

    for c in text.upper():
        if c in ALPHABET:
            x = ALPHABET.index(c)
            result += ALPHABET[(a * x + b) % 26]
        else:
            result += c

    return result


def affine_decrypt(text, a, b):
    a_inv = mod_inverse(a)

    if a_inv is None:
        return "[ERROR] a tidak memiliki inverse modular"

    result = ""

    for c in text.upper():
        if c in ALPHABET:
            x = ALPHABET.index(c)
            result += ALPHABET[(a_inv * (x - b)) % 26]
        else:
            result += c

    return result


# =============================
# HILL 2x2
# =============================
def hill_matrix_key(key):
    key = key.upper().replace(" ", "")

    if len(key) != 4:
        raise ValueError("Hill Cipher key harus 4 huruf (2x2 matrix)")

    nums = [ALPHABET.index(c) for c in key]
    return np.array(nums).reshape(2, 2)


def hill_encrypt(text, key):
    mat = hill_matrix_key(key)

    text = normalize_text(text)
    if len(text) % 2 == 1:
        text += "X"

    result = ""

    for i in range(0, len(text), 2):
        pair = np.array([
            ALPHABET.index(text[i]),
            ALPHABET.index(text[i+1])
        ])

        enc = mat.dot(pair) % 26
        result += ALPHABET[enc[0]] + ALPHABET[enc[1]]

    return result


def hill_decrypt(text, key):
    mat = hill_matrix_key(key)

    det = int(round(np.linalg.det(mat)))
    det_inv = mod_inverse(det % 26)

    if det_inv is None:
        return "[ERROR] matrix tidak invertible"

    adj = np.round(det * np.linalg.inv(mat)).astype(int)
    inv = (det_inv * adj) % 26

    result = ""

    for i in range(0, len(text), 2):
        pair = np.array([
            ALPHABET.index(text[i]),
            ALPHABET.index(text[i+1])
        ])

        dec = inv.dot(pair) % 26
        result += ALPHABET[dec[0]] + ALPHABET[dec[1]]

    return result
