import math

ALPHABET_SIZE = 26

def caesar_keyspace():
    return ALPHABET_SIZE


def affine_keyspace():
    valid_a = [a for a in range(1, 26) if math.gcd(a, 26) == 1]
    return len(valid_a) * ALPHABET_SIZE


def vigenere_keyspace(max_len=3):
    return sum(ALPHABET_SIZE ** i for i in range(1, max_len + 1))


def total_bruteforce_keyspace(max_vigenere_len=3):
    return (
        caesar_keyspace()
        + affine_keyspace()
        + vigenere_keyspace(max_vigenere_len)
    )


def total_algorithms():
    return {
        "hash": 4,    
        "cipher": 5,        
        "bruteforce": 3     
    }
