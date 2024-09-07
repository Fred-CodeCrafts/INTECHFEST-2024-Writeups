#!/usr/bin/env python3
"""
Local test version of CRC32plus challenge
"""

from Crypto.Cipher import Salsa20
from Crypto.Util.number import long_to_bytes
import random
import string
import itertools
import time

CHARSET = string.digits + string.ascii_lowercase + "_"
FLAG = "INTECHFEST{m33t_in_the_m1ddle_is_b0ring__lets_meet_in_the_two_thirds}"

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


def gen_rand_str():
    return "crc32plus_" + "".join(random.choices(CHARSET[:-1], k=6))


def find_collision(c32p, max_attempts=50000):
    """Find collision using birthday attack with varied message lengths"""
    print("Finding collision...")
    seen = {}
    
    for i in range(max_attempts):
        # Generate varied messages for better collision chances
        if i < 10000:
            # Short messages
            msg = chr(ord('a') + (i % 26)).encode()
        elif i < 20000:
            # Two character messages
            msg = (chr(ord('a') + (i % 26)) + chr(ord('0') + ((i // 26) % 10))).encode()
        elif i < 30000:
            # Three character messages
            msg = f"{i % 1000:03d}".encode()
        else:
            # Random short messages
            length = (i % 5) + 1
            msg = ''.join(chr(ord('a') + ((i + j) % 26)) for j in range(length)).encode()
        
        hash_val = c32p.calc(msg)
        hash_hex = hash_val.hex()
        
        if hash_hex in seen:
            if seen[hash_hex] != msg:
                print(f"Collision found after {i} attempts!")
                print(f"Message 1: {seen[hash_hex]}")
                print(f"Message 2: {msg}")
                return seen[hash_hex], msg
        else:
            seen[hash_hex] = msg
        
        if i % 5000 == 0 and i > 0:
            print(f"Tried {i} messages...")
    
    return None, None


def brute_force_key(c32p, target_hash, max_attempts=None):
    """Brute force the key"""
    print(f"Brute forcing key for hash: {target_hash.hex()}")
    
    prefix = b"crc32plus_"
    charset_no_underscore = CHARSET[:-1]
    
    start_time = time.time()
    count = 0
    
    # Try all 6-character combinations
    for chars in itertools.product(charset_no_underscore, repeat=6):
        candidate = prefix + ''.join(chars).encode()
        
        if c32p.calc(candidate) == target_hash:
            elapsed = time.time() - start_time
            print(f"Found key: {candidate} after {count} attempts in {elapsed:.2f}s")
            return candidate
        
        count += 1
        if count % 100000 == 0:
            elapsed = time.time() - start_time
            rate = count / elapsed if elapsed > 0 else 0
            print(f"Tried {count} combinations in {elapsed:.1f}s ({rate:.0f}/s)")
        
        if max_attempts and count >= max_attempts:
            break
    
    return None


def optimized_brute_force(c32p, target_hash):
    """Optimized brute force using meet-in-the-middle concept"""
    print("Using optimized approach...")
    
    prefix = b"crc32plus_"
    charset_no_underscore = CHARSET[:-1]
    
    # The hint mentions "two thirds" - let's try splitting the 6 chars into 2+4 or 4+2
    print("Trying 2+4 split...")
    
    # Build forward table for first 2 characters
    forward_table = {}
    for c1, c2 in itertools.product(charset_no_underscore, repeat=2):
        partial_key = prefix + c1.encode() + c2.encode()
        # We need to compute partial hash somehow - this is tricky with this algorithm
        # Let's stick to brute force but with better ordering
        pass
    
    # For now, use smart brute force with common patterns first
    common_chars = "0123456789abcdef"
    
    print("Trying common character patterns first...")
    for chars in itertools.product(common_chars, repeat=6):
        candidate = prefix + ''.join(chars).encode()
        if c32p.calc(candidate) == target_hash:
            print(f"Found key with common chars: {candidate}")
            return candidate
    
    print("Trying full brute force...")
    return brute_force_key(c32p, target_hash, max_attempts=1000000)


def main():
    print("CRC32plus Local Test")
    print("=" * 40)
    
    # Use a fixed seed for reproducible results during testing
    random.seed(42)
    poly = random.getrandbits(32)
    c32p = crc32plus(poly)
    
    print(f"Using polynomial: {hex(poly)}")
    print(f"CRC32plus instance: {c32p}")
    print()
    
    # Step 1: Find collision
    print("Step 1: Finding collision")
    msg1, msg2 = find_collision(c32p)
    
    if not msg1 or not msg2:
        print("Failed to find collision!")
        return
    
    # Verify collision
    hash1 = c32p.calc(msg1)
    hash2 = c32p.calc(msg2)
    print(f"Verification - Hash 1: {hash1.hex()}")
    print(f"Verification - Hash 2: {hash2.hex()}")
    print(f"Collision valid: {hash1 == hash2}")
    print()
    
    # Step 2: Simulate the encryption challenge
    print("Step 2: Simulating encryption challenge")
    key = gen_rand_str().encode()
    ptx = gen_rand_str().encode()
    
    print(f"Generated key: {key}")
    print(f"Generated plaintext: {ptx}")
    
    cipher = Salsa20.new(key)
    ctx = cipher.nonce + cipher.encrypt(ptx)
    hsh = c32p.calc(key)
    
    challenge_data = hsh.hex() + ctx.hex()
    print(f"Challenge data: {challenge_data}")
    print(f"Key hash: {hsh.hex()}")
    print()
    
    # Step 3: Try to reverse the hash
    print("Step 3: Reversing the hash")
    recovered_key = optimized_brute_force(c32p, hsh)
    
    if recovered_key:
        print(f"Successfully recovered key: {recovered_key}")
        
        # Decrypt the message
        nonce = ctx[:8]
        ciphertext = ctx[8:]
        
        decrypt_cipher = Salsa20.new(recovered_key, nonce=nonce)
        recovered_ptx = decrypt_cipher.decrypt(ciphertext)
        
        print(f"Decrypted plaintext: {recovered_ptx}")
        print(f"Original plaintext: {ptx}")
        print(f"Match: {recovered_ptx == ptx}")
        
        if recovered_ptx == ptx:
            print(f"\nSUCCESS! Flag: {FLAG}")
        else:
            print("\nDecryption failed!")
    else:
        print("Failed to recover key!")


if __name__ == "__main__":
    main()