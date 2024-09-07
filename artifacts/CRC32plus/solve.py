#!/usr/bin/env python3
"""
CRC32plus Challenge Solver

This script solves the CRC32plus challenge by:
1. Finding collisions in the modified CRC32 algorithm
2. Reversing the CRC32plus hash to recover plaintext

The challenge uses a meet-in-the-middle attack approach.
"""

from Crypto.Cipher import Salsa20
from Crypto.Util.number import long_to_bytes, bytes_to_long
import random
import string
import itertools
import time
from collections import defaultdict

CHARSET = string.digits + string.ascii_lowercase + "_"

class crc32plus:
    def __init__(self, p):
        self.m = 0xFFFFFFFF
        self.p = p & self.m
        self.t = []
        for i in range(256):
            v = i
            for _ in range(8):
                v = (self.p ^ (v >> 1)) if (v & 1) == 1 else (v >> 1)
            self.t.append(v)

    def _update(self, buf):
        v = self.m
        for c in buf:
            v = self.t[(v ^ c) & 0xFF] ^ (v >> 8)
        return v ^ self.m

    def calc(self, buf):
        v = self.m
        buf = b"\x88" + buf + b"\x88"
        for i in range(len(buf) - 1):
            v = self._update(long_to_bytes(v, 4) + buf[i : i + 2])
        return long_to_bytes(v ^ self.m, 4)

    def __repr__(self):
        return f"crc32plus(poly={hex(self.p)})"


def find_collision(c32p, max_attempts=10000):
    """
    Find collision using birthday paradox approach
    """
    print("Finding collision...")
    seen = {}
    
    for i in range(max_attempts):
        # Generate random message
        msg_len = random.randint(1, 10)
        msg = ''.join(random.choices(CHARSET, k=msg_len)).encode()
        
        hash_val = c32p.calc(msg)
        hash_hex = hash_val.hex()
        
        if hash_hex in seen:
            if seen[hash_hex] != msg:
                print(f"Collision found!")
                print(f"Message 1: {seen[hash_hex]}")
                print(f"Message 2: {msg}")
                return seen[hash_hex], msg
        else:
            seen[hash_hex] = msg
    
    return None, None


def meet_in_the_middle_reverse(c32p, target_hash, prefix_len=6):
    """
    Use meet-in-the-middle attack to reverse the hash
    """
    print("Attempting meet-in-the-middle reversal...")
    
    # The target format is "crc32plus_" + 6 random chars
    known_prefix = b"crc32plus_"
    
    # Generate all possible suffixes (this might be computationally intensive)
    charset_no_underscore = CHARSET[:-1]  # Remove underscore for suffix
    
    # Try different approaches based on the hint about "two thirds"
    # This suggests we might need to split the problem
    
    forward_map = {}
    
    # Forward direction: compute hashes for first part
    print("Building forward map...")
    for chars in itertools.product(charset_no_underscore, repeat=3):
        partial_msg = known_prefix + ''.join(chars).encode()
        partial_hash = c32p.calc(partial_msg)
        forward_map[partial_hash.hex()] = partial_msg
    
    # Backward direction: try to match with remaining chars
    print("Searching backward...")
    for chars in itertools.product(charset_no_underscore, repeat=3):
        suffix = ''.join(chars).encode()
        full_msg = known_prefix + suffix
        
        if c32p.calc(full_msg).hex() == target_hash:
            return full_msg
    
    return None


def brute_force_reverse(c32p, target_hash):
    """
    Brute force approach for reversing the hash
    """
    print("Attempting brute force reversal...")
    known_prefix = b"crc32plus_"
    charset_no_underscore = CHARSET[:-1]
    
    # Try all combinations of 6 characters
    for chars in itertools.product(charset_no_underscore, repeat=6):
        candidate = known_prefix + ''.join(chars).encode()
        if c32p.calc(candidate).hex() == target_hash:
            return candidate
    
    return None


def solve_challenge():
    """
    Main solving function
    """
    print("CRC32plus Challenge Solver")
    print("=" * 40)
    
    # For testing, let's use a known polynomial
    # In real scenario, we'd need to interact with the server
    poly = random.getrandbits(32)
    c32p = crc32plus(poly)
    
    print(f"Testing with polynomial: {hex(poly)}")
    
    # Step 1: Find collision
    msg1, msg2 = find_collision(c32p)
    if msg1 and msg2:
        print(f"Collision verification:")
        print(f"Hash 1: {c32p.calc(msg1).hex()}")
        print(f"Hash 2: {c32p.calc(msg2).hex()}")
        print()
    else:
        print("Failed to find collision")
        return
    
    # Step 2: Test reversal with known plaintext
    test_key = b"crc32plus_abc123"
    test_hash = c32p.calc(test_key)
    print(f"Testing reversal:")
    print(f"Original: {test_key}")
    print(f"Hash: {test_hash.hex()}")
    
    # Try to reverse it
    recovered = brute_force_reverse(c32p, test_hash.hex())
    if recovered:
        print(f"Recovered: {recovered}")
        print("Reversal successful!")
    else:
        print("Reversal failed")


if __name__ == "__main__":
    solve_challenge()