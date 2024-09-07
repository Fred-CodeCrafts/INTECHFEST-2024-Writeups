#!/usr/bin/env python3
"""
Final CRC32plus solver - connects to the actual challenge
"""

import socket
import re
import itertools
import string
import time
import random
from Crypto.Cipher import Salsa20
from Crypto.Util.number import long_to_bytes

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


def connect_to_server(host='localhost', port=5301):
    """Connect to the challenge server"""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(10)
    try:
        sock.connect((host, port))
        return sock
    except Exception as e:
        print(f"Failed to connect: {e}")
        return None


def recv_line(sock):
    """Receive a line from the socket"""
    data = b''
    while b'\n' not in data:
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data.decode().strip()


def send_line(sock, data):
    """Send a line to the socket"""
    sock.send(data.encode() + b'\n')


def extract_poly(message):
    """Extract polynomial from server message"""
    match = re.search(r'poly=0x([0-9a-f]+)', message)
    if match:
        return int(match.group(1), 16)
    return None


def find_collision_optimized(c32p, timeout=30):
    """Optimized collision finding"""
    print("Finding collision with optimized approach...")
    seen = {}
    start_time = time.time()
    
    # Try different strategies
    strategies = [
        # Strategy 1: Very short messages
        lambda i: bytes([i % 256]),
        # Strategy 2: Two bytes
        lambda i: bytes([i % 256, (i // 256) % 256]),
        # Strategy 3: Simple patterns
        lambda i: f"{i % 1000:03d}".encode(),
        # Strategy 4: Character combinations
        lambda i: ''.join(chr(ord('a') + ((i + j) % 26)) for j in range((i % 4) + 1)).encode(),
    ]
    
    for strategy_idx, strategy in enumerate(strategies):
        print(f"Trying strategy {strategy_idx + 1}...")
        
        for i in range(10000):  # Limit per strategy
            if time.time() - start_time > timeout:
                print("Timeout reached")
                return None, None
            
            try:
                msg = strategy(i)
                hash_val = c32p.calc(msg).hex()
                
                if hash_val in seen and seen[hash_val] != msg:
                    print(f"Collision found with strategy {strategy_idx + 1}!")
                    print(f"Message 1: {seen[hash_val]}")
                    print(f"Message 2: {msg}")
                    return seen[hash_val], msg
                
                seen[hash_val] = msg
                
            except Exception as e:
                continue
    
    return None, None


def brute_force_key_smart(c32p, target_hash, timeout=60):
    """Smart brute force with optimizations"""
    print(f"Smart brute force for hash: {target_hash.hex()}")
    
    prefix = b"crc32plus_"
    charset_no_underscore = CHARSET[:-1]
    
    start_time = time.time()
    count = 0
    
    # Strategy 1: Common patterns first
    common_patterns = [
        "123456", "abcdef", "000000", "111111", "aaaaaa", "012345", 
        "fedcba", "654321", "qwerty", "asdfgh", "zxcvbn", "098765",
        "ffffff", "deadbe", "cafeba", "badbad", "c0ffee", "facade"
    ]
    
    print("Trying common patterns...")
    for pattern in common_patterns:
        if len(pattern) == 6 and all(c in charset_no_underscore for c in pattern):
            candidate = prefix + pattern.encode()
            if c32p.calc(candidate) == target_hash:
                print(f"Found with pattern: {candidate}")
                return candidate
    
    # Strategy 2: Systematic search with time limit
    print("Systematic search...")
    
    # Try shorter combinations first (more likely to succeed quickly)
    for length in range(1, 7):  # 1 to 6 characters
        if time.time() - start_time > timeout:
            break
            
        print(f"Trying {length}-character combinations...")
        
        for chars in itertools.product(charset_no_underscore, repeat=length):
            if time.time() - start_time > timeout:
                break
                
            # Pad to 6 characters with 'a'
            padded_chars = list(chars) + ['a'] * (6 - length)
            candidate = prefix + ''.join(padded_chars[:6]).encode()
            
            if c32p.calc(candidate) == target_hash:
                elapsed = time.time() - start_time
                print(f"Found key: {candidate} in {elapsed:.2f}s after {count} attempts")
                return candidate
            
            count += 1
            if count % 50000 == 0:
                elapsed = time.time() - start_time
                rate = count / elapsed if elapsed > 0 else 0
                print(f"Tried {count} combinations ({rate:.0f}/s)")
    
    return None


def solve_challenge():
    """Main solving function"""
    print("CRC32plus Challenge Solver")
    print("=" * 50)
    
    # Connect to server
    sock = connect_to_server()
    if not sock:
        return False
    
    try:
        # Receive initial challenge
        initial_msg = recv_line(sock)
        print(f"Server: {initial_msg}")
        
        # Extract polynomial
        poly = extract_poly(initial_msg)
        if not poly:
            print("Failed to extract polynomial")
            return False
        
        print(f"Extracted polynomial: 0x{poly:08x}")
        c32p = crc32plus(poly)
        
        # Find collision
        print("\nStep 1: Finding collision")
        msg1, msg2 = find_collision_optimized(c32p)
        
        if not msg1 or not msg2:
            print("Failed to find collision")
            return False
        
        # Verify collision
        hash1 = c32p.calc(msg1)
        hash2 = c32p.calc(msg2)
        print(f"Collision verification:")
        print(f"  Hash 1: {hash1.hex()}")
        print(f"  Hash 2: {hash2.hex()}")
        print(f"  Valid: {hash1 == hash2}")
        
        # Send collision
        print("\nSending collision...")
        send_line(sock, msg1.decode('latin-1'))
        send_line(sock, msg2.decode('latin-1'))
        
        # Receive encryption challenge
        challenge_msg = recv_line(sock)
        print(f"Server: {challenge_msg}")
        
        # Parse challenge data
        if "Prove that you can reverse this crc32plus:" in challenge_msg:
            hex_data = challenge_msg.split(": ")[1]
            hash_hex = hex_data[:8]  # First 4 bytes
            encrypted_hex = hex_data[8:]  # Rest is nonce + ciphertext
            
            print(f"Hash to reverse: {hash_hex}")
            print(f"Encrypted data: {encrypted_hex}")
            
            target_hash = bytes.fromhex(hash_hex)
            
            # Try to recover the key
            print("\nStep 2: Recovering key")
            recovered_key = brute_force_key_smart(c32p, target_hash)
            
            if not recovered_key:
                print("Failed to recover key")
                return False
            
            print(f"Recovered key: {recovered_key}")
            
            # Decrypt the message
            encrypted_data = bytes.fromhex(encrypted_hex)
            nonce = encrypted_data[:8]
            ciphertext = encrypted_data[8:]
            
            cipher = Salsa20.new(recovered_key, nonce=nonce)
            plaintext = cipher.decrypt(ciphertext)
            
            print(f"Decrypted plaintext: {plaintext}")
            
            # Send plaintext
            send_line(sock, plaintext.decode())
            
            # Get flag
            flag_msg = recv_line(sock)
            print(f"\nFLAG: {flag_msg}")
            
            return True
        
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    finally:
        sock.close()


if __name__ == "__main__":
    success = solve_challenge()
    if success:
        print("\n🎉 Challenge solved successfully!")
    else:
        print("\n❌ Challenge failed")