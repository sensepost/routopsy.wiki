# Auth cracking

Routopsy's [scan](DRP-Usage#scan) only weaponises **unauthenticated** speakers.
A speaker using cryptographic authentication (keyed-MD5 / HMAC) is reported but
skipped — injecting into it needs the key. `--crack` closes that gap: it
captures the authenticated packets, recomputes each protocol's keyed digest for
every word in a wordlist, and recovers the key offline. With the key you go back
and run the normal attack with [`--password`](Routopsy#flags), injecting into
the session the scanner had to skip.

Cracking is offline and passive — you only need to *see* the authenticated
traffic, never to interact with the speaker.

## Supported protocols

| Protocol | Authentication | Construction |
|----------|----------------|--------------|
| OSPFv2 | keyed-MD5 (RFC 2328-D) | `MD5(packet ‖ key₁₆)` |
| RIPv2  | keyed-MD5 (RFC 2082)   | `MD5(datagram[:-16] ‖ key₁₆)` |
| IS-IS  | HMAC-MD5 (RFC 5304)    | `HMAC-MD5(key, PDU)` |
| BGP    | TCP-MD5 (RFC 2385)     | `MD5(pseudohdr ‖ segment ‖ key)` |
| HSRPv1 | MD5 (RFC 1828)         | `MD5(keyblock ‖ salt ‖ key)` |
| EIGRP  | MD5 (Cisco)            | `MD5(packet ‖ key, zero-padded ≥16)` |

`key₁₆` is the key zero-padded/truncated to 16 bytes. Every construction was
validated against real captured packets (and, for HSRP/EIGRP — which no free
daemon emits — against public captures and John the Ripper's own test vectors).

## Capturing

Routopsy cracks packets it captures live on an interface, or reads from a pcap.

The multicast IGPs (OSPF, RIP, IS-IS) are visible to anyone on the segment, so
a live capture on the attack interface sees them directly:

```bash
sudo .venv/bin/python main.py --crack --interface eth0 \
  --wordlist /usr/share/wordlists/rockyou.txt --scan-timeout 25
```

```
[+][OSPF] 10.99.99.1 - OSPFv2 keyed-MD5 (RFC 2328-D)  KEY RECOVERED: ospfkey123
[+][ISIS] 10.99.99.3 - IS-IS HMAC-MD5 (RFC 5304)      KEY RECOVERED: isiskey123
[+][RIP]  10.99.99.2 - RIPv2 keyed-MD5 (RFC 2082)     KEY RECOVERED: ripkey123
```

`--scan-timeout` bounds the live capture; RIP's periodic response is usually the
slowest to arrive. One key is recovered per speaker (many packets from the same
speaker share a key, so Routopsy dedupes them).

BGP, HSRP and EIGRP (unicast / point-to-point) are better captured where the
traffic actually flows — a SPAN port, an on-path position, or (in a lab) inside
one of the speakers — and then cracked from the pcap:

```bash
sudo .venv/bin/python main.py --crack --pcap session.pcap \
  --wordlist /usr/share/wordlists/rockyou.txt
```

## Exporting to John the Ripper / hashcat

When the key isn't in your wordlist, hand the work to a GPU rig. `--john <file>`
writes each captured challenge as a John the Ripper **jumbo** hash line:

```bash
sudo .venv/bin/python main.py --crack --pcap session.pcap --john hashes.txt
```

| Protocol | John format |
|----------|-------------|
| OSPFv2 / RIPv2 | `net-md5` |
| BGP | `tcp-md5` |
| HSRPv1 | `hsrp` |
| EIGRP | `eigrp` |

IS-IS HMAC-MD5 has no John format, so those challenges are not exported. Crack
the file with a jumbo build of John:

```bash
john --format=net-md5 --wordlist=rockyou.txt hashes.txt
john --show --format=net-md5 hashes.txt
```

`--wordlist` is optional when `--john` is given, so you can export without
cracking in-tool:

```bash
sudo .venv/bin/python main.py --crack --pcap session.pcap --john hashes.txt
```

## Using the recovered key

Feed the key back into the matching attack with `--password` to inject into the
authenticated session:

```bash
# e.g. an OSPF domain whose MD5 key you just recovered
sudo .venv/bin/python main.py --interface eth0 --protocol ospf \
  --inject 10.99.0.0/16 --target 10.10.10.1 --password ospfkey123
```

See [DRP usage](DRP-Usage) and [FHRP usage](FHRP-Usage) for the inject/redirect
commands per protocol.

## Practise it

The [Playground](Playground) ships an **auth-cracking lab**
(`playground/containerlab/auth-cracking/`) that stands up authenticated OSPF,
RIP, IS-IS and BGP speakers on one segment, with a `WALKTHROUGH.md` for the full
capture → crack → export flow.

For HSRP and EIGRP (no free daemon emits their MD5), practise against public
captures with known keys:

- **HSRP MD5** — key `openwall`:
  <https://github.com/kholia/my-pcaps/tree/master/HSRP>
- **EIGRP MD5** — key `password12345`:
  <https://github.com/kholia/my-pcaps/tree/master/EIGRP>

```bash
sudo .venv/bin/python main.py --crack --pcap HSRP-auth-md5-openwall.pcap --wordlist rockyou.txt
```
