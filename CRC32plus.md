# CRC32plus

**Category:** Crypto  
**Flag:** `INTECHFEST{m33t_in_the_m1ddle_is_b0ring__lets_meet_in_the_two_thirds}`

## 1. Challenge behavior

The server creates a random 32-bit polynomial and implements a custom CRC:

```python
buf = b"\x88" + buf + b"\x88"
for i in range(len(buf) - 1):
    v = self._update(long_to_bytes(v, 4) + buf[i:i + 2])
```

It first asks for two distinct messages with the same result, then generates:

- a random key matching `crc32plus_` plus six characters;
- random plaintext with the same format;
- a Salsa20-encrypted plaintext;
- `crc32plus(key)` as a 4-byte hash.

The server sends the key hash and encrypted blob. The answer must be the plaintext corresponding to the unknown key.

## 2. Collision phase

For a 32-bit output, a birthday search is sufficient:

```python
seen = {}
for msg in candidates:
    h = c32p.calc(msg).hex()
    if h in seen and seen[h] != msg:
        print(seen[h], msg)
        break
    seen[h] = msg
```

The collision pair is sent as `Message #1` and `Message #2`.

## 3. Recovering the key

The server key is restricted to:

```text
crc32plus_ + 6 chars
charset = digits + lowercase ASCII
```

This means every candidate can be tested by computing `c32p.calc(candidate)`.

```python
from itertools import product
import string

chars = string.digits + string.ascii_lowercase
prefix = b"crc32plus_"

for suffix in product(chars, repeat=6):
    candidate = prefix + "".join(suffix).encode()
    if c32p.calc(candidate) == target_hash:
        print(candidate)
        break
```

## 4. Decryption

Salsa20 in the server uses the recovered key, and its nonce is the first eight bytes of the provided blob:

```python
nonce = blob[:8]
ciphertext = blob[8:]
plaintext = Salsa20.new(recovered_key, nonce=nonce).decrypt(ciphertext)
```

Submit the decrypted plaintext to receive the flag.
