# GerakSendiri

**Category:** Forensics  
**Flag:** `INTECHFEST{bluetooth_could_be_dangerous_5dff7d}`

## 1. Initial observation

The attachment is a `pcapng` capture. The challenge asks six case-sensitive questions:

1. What device attacks the victim?
2. The victim Bluetooth name
3. The victim MAC address
4. The first app used to open WhatsApp
5. The message sent
6. The private-browser attachment

## 2. Analysis

Open `chall.pcapng` in Wireshark and filter for Bluetooth traffic. Relevant packet strings reveal:

- victim name: `asep`
- MAC address: `10:82:d7:92:50:80`
- browser activity
- WhatsApp message: `l33t1337`
- private-browser attachment: `akhirnya aku dapet flag asikkkk`

The attacker device label is `bluetooth`.

ASCII extraction with tools such as `strings` or Wireshark's packet search is sufficient to locate the values.

## 3. Answers

| # | Answer |
|---|---|
| 1 | `bluetooth` |
| 2 | `asep` |
| 3 | `10:82:d7:92:50:80` |
| 4 | `browser` |
| 5 | `l33t1337` |
| 6 | `akhirnya aku dapet flag asikkkk` |
