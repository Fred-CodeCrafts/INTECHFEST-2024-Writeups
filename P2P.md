# P2P

**Category:** Forensics  
**Flag:** `INTECHFEST{torR3nting_1s_not_4ctu4lLy_4_Crim3_7b14f98e9b}`

## 1. Recovering lost objects

The challenge provides packet/capture and piece data instead of a complete torrent. The useful approach is to scan raw binary data for zlib streams, decompress each stream, and identify Git-style `blob`, `tree`, or commit objects.

```python
import zlib
import re

data = open("pieces.dump", "rb").read()
for match in re.finditer(b"\x78\x01|\x78\x9c|\x78\xda", data):
    try:
        print(zlib.decompress(data[match.start():]))
    except zlib.error:
        pass
```

One decompressed object is a 128-byte key. Other decompressed objects contain encrypted text.

## 2. Cipher

The key initializes an RC4-like KSA/PRGA state:

```python
S = list(range(256))
j = 0
for i in range(256):
    j = (j + S[i] + key[i % len(key)]) % 256
    S[i], S[j] = S[j], S[i]
```

Encryption and decryption use the same operation because it is a XOR stream cipher.

## 3. Finding the flag

Test each recovered key against every plausible recovered payload:

```python
cipher = Encrypt(key)
plaintext = bytes(cipher.encrypt(payload))
if b"INTECHFEST" in plaintext:
    print(plaintext)
```

The matching key decrypts the payload to the flag.
