
import zlib
import re
import hashlib
import os

def sha1(data):
    return hashlib.sha1(data).hexdigest()

class Encrypt:
    def __init__(self, key):
        self.key = [k for k in key]
        self.S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + self.S[i] + self.key[i % len(self.key)]) % 256
            self.S[i], self.S[j] = self.S[j], self.S[i]
        self.i = 0
        self.j = 0

    def encrypt(self, data):
        res = bytearray()
        for byte in data:
            self.i = (self.i + 1) % 256
            self.j = (self.j + self.S[self.i]) % 256
            self.S[self.i], self.S[self.j] = self.S[self.j], self.S[self.i]
            res.append(byte ^ self.S[(self.S[self.i] + self.S[self.j]) % 256])
        return res

def solve_p2p(filepath):
    print(f"Scanning {filepath}...")
    try:
        with open(filepath, 'rb') as f:
            data = f.read()
    except FileNotFoundError:
        print("File not found.")
        return

    # 1. Extract all zlib chunks (potential git objects)
    chunks = []
    regex = re.compile(b'(\x78\x01|\x78\x9c|\x78\xda)')
    visited = set()
    
    print("Extracting zlib streams...")
    for match in regex.finditer(data):
        start = match.start()
        if start in visited: continue
        visited.add(start)
        try:
            decompressed = zlib.decompress(data[start:])
            chunks.append(decompressed)
        except:
            pass
            
    print(f"Extracted {len(chunks)} chunks.")
    
    # 2. Identify Git Objects (Blob, Tree)
    # Reconstruct blobs from chunks (handle both loose and packed logic implicitly by just looking at content)
    # If it's a loose object, decompressed starts with "type size\0content".
    # If it's a packed object, decompressed IS the content (or delta, but let's assume non-delta for small files).
    
    # We'll just collect ALL potential content.
    # If it starts with "blob " etc, parse it.
    # If it doesn't, assume it IS the content.
    
    potential_keys = []
    potential_flags = []
    
    for chunk in chunks:
        content = chunk
        if chunk.startswith(b'blob '):
            null_idx = chunk.find(b'\x00')
            if null_idx != -1:
                content = chunk[null_idx+1:]
        
        # Filter based on size/heuristics
        if len(content) == 128: # Key size
            potential_keys.append(content)
        elif len(content) < 1000 and len(content) > 10: # Arbitrary flag size
            # exclude known non-flags
            if b'tree ' in content or b'commit ' in content or b'Encrypt' in content or b'ssh-rsa' in content:
                continue
            potential_flags.append(content)
            
    print(f"Found {len(potential_keys)} potential keys and {len(potential_flags)} potential encrypted flags.")
    
    # 3. Brute Force Decrypt
    # Try every key on every flag
    for i, key in enumerate(potential_keys):
        # Deduplicate keys?
        pass # Enumerating is fine
        
        for j, flag_enc in enumerate(potential_flags):
            try:
                cipher = Encrypt(key)
                decrypted = cipher.encrypt(flag_enc)
                
                # Check for flag format
                if b'INTECHFEST' in decrypted or b'flag{' in decrypted.lower():
                    print(f"\n[+] SUCCESS! Match found.")
                    print(f"Key index: {i}")
                    print(f"Flag index: {j}")
                    try:
                        print(f"Decrypted: {decrypted.decode()}")
                    except:
                        print(f"Decrypted (repr): {decrypted}")
                    return # Stop after first match? Maybe continue.
            except Exception as e:
                pass
                
    print("\nBrute force complete.")

if __name__ == '__main__':
    # Also scan pieces.dump if available
    solve_p2p(r'c:\Users\frede\OneDrive\Documents\INTECHFEST-CTF-2024-Challenges-Public\Forensics\P2P\dist\analysis\p2p.pcapng')
    print("-" * 20)
    if os.path.exists('pieces.dump'):
        solve_p2p('pieces.dump')
