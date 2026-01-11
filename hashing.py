import hashlib, hmac, os

ALGORITHMS = {
    "MD5": hashlib.md5,
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}

def hash_text(text, algo):
    func = ALGORITHMS[algo]
    return func(text.encode()).hexdigest()


def hash_file(file, algo):
    func = ALGORITHMS[algo]
    h = func()

    for chunk in iter(lambda: file.read(4096), b""):
        h.update(chunk)

    file.seek(0)
    return h.hexdigest()


# ------------- HASH + SALT -------------
def hash_text_with_salt(text, algo):
    salt = os.urandom(16).hex()
    func = ALGORITHMS[algo]

    hashed = func((salt + text).encode()).hexdigest()

    return {
        "salt": salt,
        "hash": hashed,
        "combined": f"{salt}${hashed}"
    }


# ------------- HMAC (Secret Key Hashing) -------------
def hmac_text(text, key, algo):
    func = ALGORITHMS[algo]
    return hmac.new(key.encode(), text.encode(), func).hexdigest()
