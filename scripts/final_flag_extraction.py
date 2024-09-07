#!/usr/bin/env python3
"""
CRITICAL REALIZATION: Each DNS query name itself contains the exfiltrated data!
The domains are random/unique. The ENTIRE query name is the base64 data.
"""

import subprocess
import base64
import re

pcap_path = '/mnt/c/Users/frede/OneDrive/Documents/INTECHFEST-CTF-2024-Challenges-Public/Forensics/Staged/dist/staged_extracted/staged.pcap'

cmd = [
    'wsl', '--', 'bash', '-c',
    f"tshark -r '{pcap_path}' -Y 'dns.flags.response == 0' -T fields -e frame.number -e dns.qry.name 2>/dev/null"
]

result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
lines = result.stdout.strip().split('\n')

queries = []
for line in lines:
    parts = line.strip().split('\t')
    if len(parts) >= 2:
        frame = int(parts[0])
        query_name = parts[1]
        queries.append((frame, query_name))

queries.sort()  # Sort by frame number (chronological order)

print(f"Total queries: {len(queries)}")
print(f"\nFirst 10 queries:")
for i, (frame, name) in enumerate(queries[:10]):
    print(f"{i+1}. Frame {frame}: {name}")

# Try extracting the base64 data from the ENTIRE query names
print("\n\n=== Extracting base64 from full query names ===")

# Remove dots and TLDs, combine all
all_data = ''.join([name.replace('.', '') for _, name in queries])

# Or maybe just take the first label (subdomain)
subdomain_data = ''.join([name.split('.')[0] for _, name in queries if '.' in name])

print(f"Combined query data (no dots): {len(all_data)} chars")
print(f"Combined subdomain data: {len(subdomain_data)} chars")

# Try decoding subdomain data
try:
    padding = (4 - len(subdomain_data) % 4) % 4
    decoded = base64.b64decode(subdomain_data + '=' * padding)
    print(f"\nDecoded subdomain data: {len(decoded)} bytes")
    
    # Search for flag
    flag_match = re.search(rb'INTECHFEST\{[^}]+\}', decoded)
    if flag_match:
        print(f"\n{'='*70}")
        print(f"*** FOUND THE FLAG (THE STOLEN DATA): ***")
        print(f"{flag_match.group().decode()}")
        print(f"{'='*70}\n")
    else:
        print("No flag pattern found in decoded data")
        # Show preview
        print(f"First 200 bytes: {decoded[:200]}")
        print(f"Hex: {decoded[:100].hex()}")
        
        # Check if it's text
        try:
            text = decoded.decode('utf-8', errors='ignore')
            if 'INTECH' in text or 'flag' in text.lower():
                print(f"\nFound keywords in text:")
                print(text[:1000])
        except:
            pass
        
except Exception as e:
    print(f"Decode error: {e}")

print("\nAnalysis complete.")
