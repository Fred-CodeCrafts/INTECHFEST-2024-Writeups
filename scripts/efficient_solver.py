#!/usr/bin/env python3
"""
Efficient CRC32plus solver based on the challenge hints
"""

from Crypto.Cipher import Salsa20
from Crypto.Util.number import long_to_bytes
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


def find_simple_collision(c32p):
    """Find collision using very simple messages"""
    print("Finding collision with simple approach...")
    
    # Try empty vs single char
    msg1 = b""
    msg2 = b"a"
    
    if c32p.calc(msg1) == c32p.calc(msg2):
        return msg1, msg2
    
    # Try single characters
    for i in range(256):
        for j in range(i + 1, 256):
            msg1 = bytes([i])
            msg2 = bytes([j])
            
            if c32p.calc(msg1) == c32p.calc(msg2):
                print(f"Found collision: {msg1} vs {msg2}")
                return msg1, msg2
    
    # Try two-byte combinations
    print("Trying two-byte combinations...")
    seen = {}
    for i in range(256):
        for j in range(256):
            msg = bytes([i, j])
            hash_val = c32p.calc(msg).hex()
            
            if hash_val in seen and seen[hash_val] != msg:
                print(f"Found collision: {seen[hash_val]} vs {msg}")
                return seen[hash_val], msg
            
            seen[hash_val] = msg
    
    return None, None


def meet_in_middle_key_recovery(c32p, target_hash):
    """
    Meet-in-the-middle attack for key recovery
    Based on hint about "two thirds"
    """
    print("Using meet-in-the-middle for key recovery...")
    
    prefix = b"crc32plus_"
    charset_no_underscore = CHARSET[:-1]  # 35 characters
    
    # Split 6 characters into 2+4 (hint about two thirds: 4/6 = 2/3)
    print("Building forward table for first 2 characters...")
    forward_table = {}
    
    # This is still computationally intensive, but more manageable
    # 35^2 = 1,225 combinations for first part
    for c1, c2 in itertools.product(charset_no_underscore, repeat=2):
        partial_key = prefix + c1.encode() + c2.encode()
        
        # We need a way to compute partial hash - this is the tricky part
        # For now, let's try a different approach
        pass
    
    # Alternative: try common patterns first
    print("Trying common patterns...")
    
    # Common patterns in CTF keys
    common_patterns = [
        "123456", "abcdef", "000000", "111111", "aaaaaa",
        "012345", "fedcba", "654321", "qwerty", "asdfgh"
    ]
    
    for pattern in common_patterns:
        if len(pattern) == 6 and all(c in charset_no_underscore for c in pattern):
            candidate = prefix + pattern.encode()
            if c32p.calc(candidate) == target_hash:
                print(f"Found key with pattern: {candidate}")
                return candidate
    
    # Try systematic approach with reduced search space
    print("Trying systematic search...")
    count = 0
    start_time = time.time()
    
    # Limit search to first 100,000 combinations
    for chars in itertools.product(charset_no_underscore, repeat=6):
        candidate = prefix + ''.join(chars).encode()
        
        if c32p.calc(candidate) == target_hash:
            elapsed = time.time() - start_time
            print(f"Found key: {candidate} after {count} attempts in {elapsed:.2f}s")
            return candidate
        
        count += 1
        if count >= 100000:  # Limit search
            break
        
        if count % 10000 == 0:
            elapsed = time.time() - start_time
            rate = count / elapsed if elapsed > 0 else 0
            print(f"Tried {count} combinations ({rate:.0f}/s)")
    
    return None


def analyze_crc_properties(c32p):
    """Analyze properties of the CRC32plus function"""
    print("Analyzing CRC32plus properties...")
    
    # Test with known inputs
    test_inputs = [
        b"", b"a", b"aa", b"ab", b"abc", b"test", b"1234"
    ]
    
    print("Hash values for test inputs:")
    for inp in test_inputs:
        hash_val = c32p.calc(inp)
        print(f"  {inp!r:10} -> {hash_val.hex()}")
    
    # Look for patterns
    print("\nLooking for patterns...")
    
    # Test if XOR of inputs affects output predictably
    msg1 = b"aa"
    msg2 = b"bb"
    msg3 = bytes([a ^ b for a, b in zip(msg1, msg2)])
    
    hash1 = c32p.calc(msg1)
    hash2 = c32p.calc(msg2)
    hash3 = c32p.calc(msg3)
    
    print(f"XOR test:")
    print(f"  {msg1!r} -> {hash1.hex()}")
    print(f"  {msg2!r} -> {hash2.hex()}")
    print(f"  {msg3!r} -> {hash3.hex()}")


def main():
    print("Efficient CRC32plus Solver")
    print("=" * 50)
    
    # Test with a known polynomial
    poly = 0xEDB88320  # Standard CRC32 polynomial (reversed)
    c32p = crc32plus(poly)
    
    print(f"Testing with polynomial: 0x{poly:08x}")
    
    # Analyze the function
    analyze_crc_properties(c32p)
    
    # Try to find collision
    print("\n" + "="*50)
    msg1, msg2 = find_simple_collision(c32p)
    
    if msg1 is not None and msg2 is not None:
        print(f"Collision found!")
        print(f"  Message 1: {msg1!r}")
        print(f"  Message 2: {msg2!r}")
        print(f"  Hash 1: {c32p.calc(msg1).hex()}")
        print(f"  Hash 2: {c32p.calc(msg2).hex()}")
    else:
        print("No collision found with simple approach")
    
    # Test key recovery
    print("\n" + "="*50)
    test_key = b"crc32plus_abc123"
    target_hash = c32p.calc(test_key)
    
    print(f"Testing key recovery:")
    print(f"  Target key: {test_key}")
    print(f"  Target hash: {target_hash.hex()}")
    
    recovered = meet_in_middle_key_recovery(c32p, target_hash)
    if recovered:
        print(f"  Recovered: {recovered}")
        print(f"  Success: {recovered == test_key}")
    else:
        print("  Key recovery failed")


if __name__ == "__main__":
    main()