# Layer-2 switching attacks

Before you attack the routing, you attack the switching underneath it. The
switched segment is full of unauthenticated control traffic: devices announce
themselves (LLDP), elect a root bridge (STP), and resolve IPs to MACs (ARP) —
none of it authenticated. Routopsy turns that into **recon** (map the switch and
its VLANs), a **topology attack** (become the STP root bridge), and an **on-path
intercept** (ARP MITM) — and the intercept feeds the *same* network-visibility
report the routing attacks produce.

| Mode | Protocol | What it does |
|---|---|---|
| **`--lldp-scan`** | LLDP (802.1AB) | Passively decode the directly-attached switch: identity, model/firmware, port, management IP, VLANs. |
| **`--stp-scan` / `--stp-takeover`** | STP/RSTP (802.1D/802.1w) | Observe the spanning tree, then become the **root bridge** with a superior BPDU — bend L2 paths toward you. |
| **`--arp-mitm`** | ARP (RFC 826) | Poison a victim↔gateway path to sit **on-path**, forward transparently, and report the intercepted peers. |
| **`--vlan-hop`** | 802.1Q (QinQ) | Double-tag a frame (outer = trunk native VLAN, inner = target) to inject one-way into a VLAN you can't reach. |

All four are **self-contained** modes driven over raw sockets — they need only
`--interface` and root, and don't touch the DRP `--scan`/`--attack` engine.

> These attacks are validated on isolated segments. LLDP and STP use link-local
> group MACs that the **first 802.1D bridge consumes rather than forwards**, so
> they act on the switch you are *directly* attached to — not across it. ARP, by
> contrast, is forwarded across switches.

---

## 1. LLDP recon — map the switch

LLDP (802.1AB) is announce-only: every participating device multicasts a
description of itself (to `01:80:c2:00:00:0e`, EtherType `0x88cc`) roughly every
30 seconds. `--lldp-scan` listens and decodes those announcements — **no frame is
sent** — leaking each neighbour's identity, model/firmware, the port you're
plugged into, its management IP, and its VLAN membership.

```bash
sudo -E uv run routopsy --lldp-scan --interface eth0 --scan-timeout 45
```
```
[+]LLDP neighbour: CoreSwitch-01
        chassis id    : aa:c1:ab:b8:00:3b
        port          : ether1 (ether1 - uplink to access layer)
        system desc   : <model / firmware string>
        capabilities  : Bridge, Router
        mgmt address  : 10.10.10.1
        port VLAN     : 10
        VLAN          : 10 (SERVERS)
        ttl           : 120s
```

That management IP and VLAN list are the recon payoff — they tell the DRP/FHRP/
VXLAN attacks which VLAN is management, what the upstream switch is, and where the
gateway lives. Because the "nearest bridge" group address isn't forwarded, you
learn about the switch you are *directly* attached to.

## 2. STP root-bridge takeover — own the topology

Spanning Tree elects one **root bridge** by comparing Bridge IDs (a 2-byte
priority + the 6-byte MAC); the lowest wins and all L2 forwarding bends toward it.
The election **authenticates nothing**, so a *superior* BPDU (a lower Bridge ID)
makes you the root — reshaping forwarding paths toward your port, which on a
two-port foothold puts you on an interception path, and otherwise churns the
topology (a potent DoS).

```bash
# See the current root bridge and whether we'd win:
sudo -E uv run routopsy --stp-scan --interface eth0 --scan-timeout 8

# Become the root bridge (priority 0) and hold it:
sudo -E uv run routopsy --stp-takeover --interface eth0 --scan-timeout 30
```

- The default BPDU is a **classic 802.1D Configuration BPDU** — processed by both
  Linux kernel bridges and RSTP switches (RSTP falls back to STP compatibility on
  a port that hears legacy BPDUs). Pass **`--stp-rstp`** to emit RSTP (802.1w)
  BPDUs instead.
- `--stp-priority` sets the advertised priority (default `0` — guaranteed lowest).
- Verification is honest about what a winning attacker can observe: once you win,
  the victim makes your port its **root port** and stops sending BPDUs toward you,
  so success shows as *silence*. `--stp-takeover` reports **confirmed** (a BPDU
  cited you), **likely** (no competing root remains — confirm out of band) or
  **blocked** (a different root still wins → root guard / a more-superior bridge).

> **Disruptive.** Taking the root reshapes a live L2 segment and can black-hole or
> loop traffic. Only run it where you are authorised to disrupt the segment, and
> keep out-of-band access. Switches with **BPDU guard** / **root guard** block or
> err-disable the attack — `--stp-takeover` reports those cases.

## 3. ARP MITM — on-path interception that feeds the report

ARP (RFC 826) authenticates nothing: a host caches whatever `is-at` it hears for
an IP. `--arp-mitm` replies to a victim that the gateway's IP is at *your* MAC
(and tells the gateway the reverse), enables host IP forwarding so the path stays
transparent, and sniffs the victim's conversations that now flow through you.

Commodity tools already do ARP spoofing. **Routopsy's angle is integration:** the
intercepted peers are written into the *same* network-visibility report the L3
routing attacks produce, so an L2 foothold answers the same "what can I now see?"
question.

```bash
sudo -E uv run routopsy --arp-mitm --arp-victim 10.0.0.10 --arp-gateway 10.0.0.1 \
                        --interface eth0 --scan-timeout 20 --report mitm.html
```

- `--arp-gateway` defaults to the host's default gateway.
- Each side is poisoned with both an ARP **reply** (creates a missing cache entry)
  and an ARP **request** with a spoofed sender (merge-updates an existing one).
- A victim whose gateway entry is actively `REACHABLE` and confirmed by live
  traffic may hold the real MAC until it ages — you still intercept the **return**
  path; an idle/stale entry flips **both** directions for full-duplex MITM. The
  caches are re-announced to their true mappings on exit.

> **Interception.** This silently intercepts another host's traffic. Only on
> networks you are authorised to test.

## 4. VLAN hopping — double-tagging across the trunk

An 802.1Q trunk carries one **native VLAN** untagged, so a switch **pops one tag**
when forwarding a native-VLAN frame onto the trunk. `--vlan-hop` abuses that: it
sends a frame with **two** tags — outer = the native VLAN, inner = a target VLAN.
The first switch accepts it on the native VLAN and pops the outer tag onto the
trunk, putting a frame still tagged for the **target VLAN** on the wire; the far
switch delivers it there. VLAN segmentation broken with a crafted frame.

```bash
# Hop an ICMP echo from the native VLAN into VLAN 20:
sudo -E uv run routopsy --vlan-hop --interface eth0 --vlan-native 1 --vlan-target 20 \
                        --vlan-target-ip 10.0.20.10 --vlan-src-ip 10.0.20.66

# Or inject a gratuitous ARP to poison a VLAN-20 host's cache from outside it:
sudo -E uv run routopsy --vlan-hop --interface eth0 --vlan-native 1 --vlan-target 20 \
                        --vlan-src-ip 10.0.20.1 --vlan-arp-mac 02:11:22:33:44:55
```

- It is **one-way**: only the first hop pops a tag, and the target VLAN has no
  tagged path back. So this *injects* (an ICMP probe, or a gratuitous ARP) rather
  than opening a session — which is how it chains into the rest of Routopsy: a
  forged routing packet or an ARP poison delivered one-way into an isolated VLAN.
- **Preconditions:** you must sit on the trunk's **native VLAN** (outer tag ==
  native), and the inner VLAN must be trunked to the far switch. If the native
  VLAN is unused/tagged (best practice), the outer tag isn't popped and the frame
  never crosses.
- The `--vlan-arp-mac` payload reaches the far VLAN, but whether a host *caches*
  it is the usual Linux ARP nuance (§3): an unsolicited reply won't **create** a
  missing entry, only refresh an existing one.

> **Breaks segmentation.** Only on networks you are authorised to test.

## Practice

The **[Layer-2 switching labs](Playground#layer-2-switching-labs)** reproduce all
four on a host you control:

- `playground/containerlab/lldp/` — a switch advertising LLDP + an attacker on the
  link; decode it with `--lldp-scan`.
- `playground/containerlab/stp/` — two Linux-bridge STP switches + an attacker
  foothold; take the root with `--stp-takeover`.
- `playground/containerlab/arp/` — a victim, its gateway, a server behind the
  gateway and an attacker on one segment; `--arp-mitm` poisons the path and the
  report lists the intercepted peers.
- `playground/containerlab/vlan/` — two VLAN-filtering bridge switches on an
  802.1Q trunk (native VLAN 1), an attacker on VLAN 1 and a victim on VLAN 20;
  `--vlan-hop` double-tags a frame into VLAN 20.

Each lab has a step-by-step `WALKTHROUGH.md`.

## Hardening

- **LLDP:** disable LLDP on edge/untrusted ports (or restrict what TLVs are
  advertised). It's recon, not an attack — but it hands an attacker the management
  plane and VLAN layout for free.
- **STP:** enable **BPDU guard** on access ports (err-disable a port that sends
  BPDUs) and **root guard** on ports that should never lead to the root. These
  neutralise the superior-BPDU takeover.
- **ARP:** enable **Dynamic ARP Inspection (DAI)** with DHCP snooping, and/or
  port security; static ARP for critical gateways. (Where ARP spoofing is
  mitigated by DAI/port security, the DRP `--inject-local` / `--redirect-local`
  variants intercept ingress to a host on your own subnet without it — see
  [DRP usage](DRP-Usage#local).)
- **VLAN (double-tagging):** set the trunk **native VLAN to an unused VLAN** and
  tag all native traffic (`vlan dot1q tag native`); never use VLAN 1; keep access
  ports off the trunk native; and prune trunks to only the VLANs they must carry.

> **Note on Cisco-only L2 protocols.** VLAN hopping via 802.1Q double-tagging is
> implemented (`--vlan-hop`, §4). The *switch-spoofing* variant via **DTP**
> (dynamic trunk negotiation), plus **VTP** and **CDP**, are Cisco-proprietary
> and not implemented here — they need a Cisco target.

---

> Only test networks you are authorised to. STP takeover and ARP MITM disrupt and
> intercept live traffic. See [Resources](Resources) for the protocol specs.
