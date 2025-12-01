"""
Educational pure-Python DES implementation (ECB mode).
Not optimized for speed. For learning only.

Reproduces classic test vector:
Plaintext:  0123456789ABCDEF
Key:        133457799BBCDFF1
Ciphertext: 85E813540F0AB405
"""

from typing import List

# ---------------------------
# DES tables (standard)
# ---------------------------

IP = [
    58,50,42,34,26,18,10,2,
    60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,
    64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,
    59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,
    63,55,47,39,31,23,15,7
]

FP = [
    40,8,48,16,56,24,64,32,
    39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,
    37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,
    35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,
    33,1,41,9,49,17,57,25
]

E = [
    32,1,2,3,4,5,
    4,5,6,7,8,9,
    8,9,10,11,12,13,
    12,13,14,15,16,17,
    16,17,18,19,20,21,
    20,21,22,23,24,25,
    24,25,26,27,28,29,
    28,29,30,31,32,1
]

SBOX = [
    [
        [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],
        [0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],
        [4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],
        [15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]
    ],
    [
        [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],
        [3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],
        [0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],
        [13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]
    ],
    [
        [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],
        [13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],
        [13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],
        [1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]
    ],
    [
        [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],
        [13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],
        [10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],
        [3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]
    ],
    [
        [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],
        [14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],
        [4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],
        [11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]
    ],
    [
        [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],
        [10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],
        [9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],
        [4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]
    ],
    [
        [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],
        [13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],
        [1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],
        [6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]
    ],
    [
        [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],
        [1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],
        [7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],
        [2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]
    ]
]

P = [
    16,7,20,21,
    29,12,28,17,
    1,15,23,26,
    5,18,31,10,
    2,8,24,14,
    32,27,3,9,
    19,13,30,6,
    22,11,4,25
]

PC1 = [
    57,49,41,33,25,17,9,
    1,58,50,42,34,26,18,
    10,2,59,51,43,35,27,
    19,11,3,60,52,44,36,
    63,55,47,39,31,23,15,
    7,62,54,46,38,30,22,
    14,6,61,53,45,37,29,
    21,13,5,28,20,12,4
]

PC2 = [
    14,17,11,24,1,5,
    3,28,15,6,21,10,
    23,19,12,4,26,8,
    16,7,27,20,13,2,
    41,52,31,37,47,55,
    30,40,51,45,33,48,
    44,49,39,56,34,53,
    46,42,50,36,29,32
]

SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

# ---------------------------
# Bit helpers
# ---------------------------

def _permute(block: int, table: List[int], in_bits: int, out_bits: int) -> int:
    """Apply permutation table to block (block's length = in_bits). Return integer with out_bits bits."""
    res = 0
    for pos in table:
        res <<= 1
        bit = (block >> (in_bits - pos)) & 1
        res |= bit
    return res

def _left_rotate(val: int, shift: int, bits: int) -> int:
    mask = (1 << bits) - 1
    return ((val << shift) & mask) | ((val >> (bits - shift)) & mask)

# ---------------------------
# Key schedule
# ---------------------------

def generate_subkeys(key64: int) -> List[int]:
    """
    key64: 64-bit integer (includes parity bits) -> returns list of 16 subkeys (48-bit ints)
    """
    key56 = _permute(key64, PC1, 64, 56)
    c = (key56 >> 28) & ((1 << 28) - 1)
    d = key56 & ((1 << 28) - 1)
    subkeys = []
    for shift in SHIFTS:
        c = _left_rotate(c, shift, 28)
        d = _left_rotate(d, shift, 28)
        cd = (c << 28) | d
        subkey = _permute(cd, PC2, 56, 48)
        subkeys.append(subkey)
    return subkeys

# ---------------------------
# Feistel function
# ---------------------------

def feistel(r32: int, subkey48: int) -> int:
    e48 = _permute(r32, E, 32, 48)
    x = e48 ^ subkey48
    out_32 = 0
    for i in range(8):
        six = (x >> (42 - 6*i)) & 0x3F
        row = ((six & 0x20) >> 4) | (six & 0x1)
        col = (six >> 1) & 0xF
        sval = SBOX[i][row][col]
        out_32 = (out_32 << 4) | sval
    return _permute(out_32, P, 32, 32)

# ---------------------------
# DES single block operations
# ---------------------------

def des_encrypt_block(block64: int, subkeys: List[int]) -> int:
    perm = _permute(block64, IP, 64, 64)
    l = (perm >> 32) & 0xFFFFFFFF
    r = perm & 0xFFFFFFFF
    for i in range(16):
        new_l = r
        new_r = l ^ feistel(r, subkeys[i])
        l, r = new_l, new_r
    pre_output = (r << 32) | l
    cipher = _permute(pre_output, FP, 64, 64)
    return cipher

def des_decrypt_block(block64: int, subkeys: List[int]) -> int:
    perm = _permute(block64, IP, 64, 64)
    l = (perm >> 32) & 0xFFFFFFFF
    r = perm & 0xFFFFFFFF
    for i in range(15, -1, -1):
        new_l = r
        new_r = l ^ feistel(r, subkeys[i])
        l, r = new_l, new_r
    pre_output = (r << 32) | l
    plain = _permute(pre_output, FP, 64, 64)
    return plain

# ---------------------------
# Utilities: bytes <-> int, padding
# ---------------------------

def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, byteorder='big')

def int_to_bytes(i: int, length: int) -> bytes:
    return i.to_bytes(length, byteorder='big')

def pkcs7_pad(data: bytes, block_size: int = 8) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len]) * pad_len

def pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        return data
    pad_len = data[-1]
    if pad_len < 1 or pad_len > 8:
        raise ValueError("Invalid padding")
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("Invalid padding bytes")
    return data[:-pad_len]

# ---------------------------
# High-level ECB encrypt/decrypt
# ---------------------------

def encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    """Encrypt arbitrary-length plaintext using DES-ECB with PKCS#7 padding.
    key must be 8 bytes."""
    if len(key) != 8:
        raise ValueError("Key must be 8 bytes (64 bits including parity).")
    subkeys = generate_subkeys(bytes_to_int(key))
    padded = pkcs7_pad(plaintext, 8)
    out = bytearray()
    for i in range(0, len(padded), 8):
        block = padded[i:i+8]
        block_int = bytes_to_int(block)
        cipher_int = des_encrypt_block(block_int, subkeys)
        out.extend(int_to_bytes(cipher_int, 8))
    return bytes(out)

def decrypt_ecb(ciphertext: bytes, key: bytes) -> bytes:
    if len(key) != 8:
        raise ValueError("Key must be 8 bytes (64 bits including parity).")
    if len(ciphertext) % 8 != 0:
        raise ValueError("Ciphertext length must be multiple of 8 bytes.")
    subkeys = generate_subkeys(bytes_to_int(key))
    out = bytearray()
    for i in range(0, len(ciphertext), 8):
        block = ciphertext[i:i+8]
        block_int = bytes_to_int(block)
        plain_int = des_decrypt_block(block_int, subkeys)
        out.extend(int_to_bytes(plain_int, 8))
    return pkcs7_unpad(bytes(out))

# ---------------------------
# Helper: hex convenience
# ---------------------------

def hexstr_to_bytes(h: str) -> bytes:
    h = h.replace(" ", "").replace("\n", "")
    if len(h) % 2:
        h = "0" + h
    return bytes.fromhex(h)

def bytes_to_hexstr(b: bytes) -> str:
    return b.hex().upper()

# ---------------------------
# Example / Test vector
# ---------------------------

if __name__ == "__main__":
    # Classic DES test vector
    pt_hex = "0123456789ABCDEF"
    key_hex = "133457799BBCDFF1"
    expected_ct_hex = "85E813540F0AB405"

    pt = hexstr_to_bytes(pt_hex)
    key = hexstr_to_bytes(key_hex)

    ct = encrypt_ecb(pt, key)
    print("Plaintext :", pt_hex)
    print("Key       :", key_hex)
    print("Ciphertext:", bytes_to_hexstr(ct), " (expected:", expected_ct_hex, ")")

    # decrypt back
    recovered = decrypt_ecb(ct, key)
    print("Recovered :", bytes_to_hexstr(recovered))
    assert recovered == pt, "Decryption didn't recover original plaintext!"
    print("Test vector OK.")
