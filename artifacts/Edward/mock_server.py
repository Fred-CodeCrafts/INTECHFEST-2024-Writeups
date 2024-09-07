#!/usr/bin/env python3
import socket
import threading
import os
import hashlib
import struct

# --- Ed25519 Pure Implementation (Same as solve.py) ---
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

def decode_point(b):
    y = int.from_bytes(b, 'little')
    sign = (y >> 255) & 1
    y &= (1 << 255) - 1
    x = recover_x(y)
    if x is None: return None
    if (x & 1) != sign: x = p - x
    return (x, y)

B_y = 4 * inv(5)
B_x = recover_x(B_y)
B = (B_x, B_y)

def Hint(m):
    h = hashlib.sha512(m).digest()
    return int.from_bytes(h, 'little')

def verify(vk_bytes, sig, msg):
    if len(sig) != 64:
        raise Exception("Bad signature length")
    if len(vk_bytes) != 32:
        raise Exception("Bad key length")
        
    A = decode_point(vk_bytes)
    if A is None: raise Exception("Bad public key")
    
    R_bytes = sig[:32]
    R = decode_point(R_bytes)
    if R is None: raise Exception("Bad R in signature")
    
    S_bytes = sig[32:]
    S = int.from_bytes(S_bytes, 'little')
    
    # Verify: [S]B = R + [k]A
    # k = SHA512(R || A || M)
    k = Hint(R_bytes + vk_bytes + msg)
    
    SB = point_mul(S, B)
    kA = point_mul(k, A)
    R_kA = point_add(R, kA)
    
    if SB != R_kA:
        raise Exception("Signature verification failed")
    return True

# --- Server Logic ---

def handle_client(conn):
    try:
        conn.sendall(b"vk: ")
        vk_hex = b""
        while True:
            chunk = conn.recv(1)
            if chunk == b'\n': break
            vk_hex += chunk
        
        vks = bytes.fromhex(vk_hex.decode().strip())
        
        # Check constraints
        if 0 in vks or 255 in vks:
            conn.sendall(b"Invalid key format\n")
            conn.close()
            return
            
        print(f"Client provided VK: {vks.hex()}")
        
        for i in range(50):
            suffix = os.urandom(8)
            conn.sendall(suffix.hex().encode() + b'\n')
            
            sig_hex = b""
            while True:
                chunk = conn.recv(1)
                if chunk == b'\n': break
                sig_hex += chunk
            sig = bytes.fromhex(sig_hex.decode().strip())
            
            prefix = os.urandom(8)
            conn.sendall(prefix.hex().encode() + b'\n')
            
            msg_hex = b""
            while True:
                chunk = conn.recv(1)
                if chunk == b'\n': break
                msg_hex += chunk
            msg = bytes.fromhex(msg_hex.decode().strip())
            
            # Reconstruct full signature and message
            full_sig = sig + suffix
            full_msg = prefix + msg
            
            try:
                verify(vks, full_sig, full_msg)
            except Exception as e:
                print(f"Round {i+1} failed: {e}")
                conn.sendall(b"Failed\n")
                conn.close()
                return
                
        flag = os.getenv("GZCTF_FLAG", "INTECHFEST{https://imgur.com/a/HsPr3EU}")
        conn.sendall(flag.encode() + b'\n')
        print("Success! Flag sent.")
        
    except Exception as e:
        print(f"Error: {e}")
    finally:
        conn.close()

def run_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('localhost', 5302))
    s.listen(1)
    print("Mock Server listening on 5302...")
    
    while True:
        conn, addr = s.accept()
        print(f"Connection from {addr}")
        t = threading.Thread(target=handle_client, args=(conn,))
        t.start()

if __name__ == "__main__":
    run_server()
