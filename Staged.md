# Staged

**Category:** Forensics  
**Flag:** `INTECHFEST{dyn4mic_4nalys1s_with_4_cert4in_twist_huh_368bebc9bb}`

## 1. Identify the exfiltration

The provided capture contains DNS queries. TShark can extract query names and frame numbers:

```bash
tshark -r staged.pcap \
  -Y "dns.flags.response == 0" \
  -T fields -e frame.number -e dns.qry.name
```

The subdomain on each query is a fragment of the exfiltrated value.

## 2. Reassemble and decode

Filter out the top-level domain and concatenate each subdomain:

```python
import base64

chunks = []
for _, query in queries:
    chunks.append(query.split(".", 1)[0])

raw = "".join(chunks)
padding = "=" * (-len(raw) % 4)
decoded = base64.b64decode(raw + padding)
```

Sorting by frame number or timestamp is important because it preserves the exfiltration order.

## 3. Extract the flag

The Base64-decoded data contains an `INTECHFEST{...}` string:

```python
import re
print(re.search(rb"INTECHFEST\{[^}]+\}", decoded).group().decode())
```
