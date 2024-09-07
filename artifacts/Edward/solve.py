#!/usr/bin/env python3
import socket
import struct
import hashlib
import os
import sys
import time

# --- Ed25519 Math Implementation ---
p = 2**255 - 19
d = -121665 * pow(121666, p-2, p) % p
I = pow(2, (p-1)//4, p)
L = 2**252 + 27742317777372353535851937790883648493

def inv(x):
    return pow(x, p-2, p)

def point_add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1*y2 + y1*x2) * inv(1 + d*x1*x2*y1*y2) % p
    y3 = (y1*y2 + x1*x2) * inv(1 - d*x1*x2*y1*y2) % p
    return (x3, y3)

def point_neg(P):
    x, y = P
    return ((-x) % p, y)

def point_sub(P, Q):
    return point_add(P, point_neg(Q))

def point_mul(s, P):
    Q = (0, 1)
    while s > 0:
        if s & 1:
            Q = point_add(Q, P)
        P = point_add(P, P)
        s >>= 1
    return Q

def recover_x(y):
    y2 = (y*y) % p
    u = (y2 - 1) % p
    v = (d*y2 + 1) % p
    xx = (u * inv(v)) % p
    x = pow(xx, (p+3)//8, p)
    if (x*x - xx) % p != 0:
        x = (x * I) % p
    if (x*x - xx) % p != 0:
        return None
    if x % 2 != 0:
        x = p - x
    return x

def encode_point(P):
    x, y = P
    b = bytearray(y.to_bytes(32, 'little'))
    if x & 1:
        b[31] |= 0x80
    return bytes(b)

B_y = 4 * inv(5)
B_x = recover_x(B_y)
B = (B_x, B_y)

def Hint(m):
    h = hashlib.sha512(m).digest()
    return int.from_bytes(h, 'little')

# --- Attack Logic ---

def find_malicious_key():
    print("[*] Searching for order-8 public key...")
    attempts = 0
    while True:
        attempts += 1
        y_try = int.from_bytes(os.urandom(32), 'little') % p
        x_try = recover_x(y_try)
        if x_try is None: continue
        P = (x_try, y_try)
        
        # T = [L]P has order dividing 8
        T = point_mul(L, P)
        if T == (0, 1): continue
        
        # Check byte constraints
        T_bytes = encode_point(T)
        if 0 in T_bytes or 255 in T_bytes: continue
        
        # Calculate order
        T2 = point_mul(2, T)
        T4 = point_mul(4, T)
        if T2 == (0, 1): order = 2
        elif T4 == (0, 1): order = 4
        else: order = 8
        
        print(f"[+] Found key of order {order}: {T_bytes.hex()}")
        return T, T_bytes, order

def solve():
    server_host = 'localhost'
    server_port = 5302
    
    # 1. Configure Malicious Key
    A, A_bytes, order = find_malicious_key()
    
    # Precompute multiples of A: T_table[k] = [k]A
    print("[*] Precomputing small subgroup multiples...")
    T_table = []
    curr = (0, 1) # 0*A
    for k in range(order):
        T_table.append(curr)
        curr = point_add(curr, A)
        
    # Connect
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.connect((server_host, server_port))
        print(f"[+] Connected to {server_host}:{server_port}")
    except ConnectionRefusedError:
        print("[-] Connection failed. Make sure docker is running.")
        return

    f = s.makefile('rb')
    
    # Send Public Key
    line = f.readline() # "vk: "
    print(f"Server says: {line}")
    s.sendall(A_bytes.hex().encode() + b'\n')
    
    for round_num in range(50):
        print(f"--- Round {round_num + 1} ---")
        
        # Receive suffix (8 bytes hex)
        suffix_hex = f.readline().decode().strip()
        print(f"Suffix: {suffix_hex}")
        suffix = bytes.fromhex(suffix_hex)
        
        # Construct S
        # We need S such that S ends with suffix
        # Let's use S = suffix padded with 0s (at higher bytes)
        # But wait, suffix is LITTLE endian bytes of S?
        # Ed25519 integers are little endian.
        # "sig+suffix". S is the second 32 bytes of signature.
        # The CHALLENGE INPUTS SIG (hex), then appends suffix.
        # Challenge: vk.verify(sig+suffix, ...)
        # So sig+suffix = R (32 bytes) || S_top (24 bytes) || suffix (8 bytes)
        # S_bytes = S_top || suffix
        
        S_top = b'\x00' * 24
        S_bytes = S_top + suffix
        S_int = int.from_bytes(S_bytes, 'little')
        
        # Calculate P = [S]B
        P = point_mul(S_int, B)
        
        # We target k=0 mod order => [k]A = O
        # So R = P - O = P
        R = P
        R_bytes = encode_point(R)
        
        # Construct sig to send
        # sig = R || S_top
        sig_chunk = R_bytes + S_top
        s.sendall(sig_chunk.hex().encode() + b'\n')
        
        # Receive prefix
        prefix_hex = f.readline().decode().strip()
        print(f"Prefix: {prefix_hex}")
        prefix = bytes.fromhex(prefix_hex)
        
        # Brute force msg to make H(R, A, prefix+msg) == 0 mod order
        print("Brute forcing hash...")
        nonce = 0
        while True:
            msg = nonce.to_bytes(8, 'little') # 8 byte message matches challenge randomness style
            full_msg = prefix + msg
            
            # Ed25519 hash: SHA512(R || A || M)
            # R is 32 bytes encoded
            # A is 32 bytes encoded
            h_input = R_bytes + A_bytes + full_msg
            k = Hint(h_input)
            
            if k % order == 0:
                # Found it!
                print(f"Found nonce: {nonce}, k mod {order} = 0")
                s.sendall(msg.hex().encode() + b'\n')
                break
            
            nonce += 1
            if nonce > 1000000:
                print("Failed to find nonce within reasonable time")
                break
                
    # Read flag
    flag = f.read().decode()
    print("\n[SUCCESS] Flag:")
    print(flag)

if __name__ == '__main__':
    solve()
