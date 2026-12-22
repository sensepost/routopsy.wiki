# GENEVE overlay hijacking

GENEVE ([RFC 8926](https://datatracker.ietf.org/doc/html/rfc8926)) stretches an
overlay across an IP fabric by wrapping an inner frame in **UDP/6081**, keyed by
a 24-bit **VNI** — the same shape as VXLAN, plus a base-header **protocol type**
so the inner payload can be a bridged Ethernet frame (`0x6558`, the default) or a
bare L3 packet (`0x0800`/`0x86DD`). It is the tunnel behind **VMware NSX-T**,
**OVN / OVN-Kubernetes**, **OpenStack Neutron**, and **AWS Gateway Load Balancer**
appliance insertion. Like the rest of the **VU#199397** decapsulate-and-route
family (GRE, IP-in-IP, 6in4), a GENEVE endpoint decapsulates *any* well-formed
frame for a VNI it serves **without checking the outer source IP**; in the common
flood-and-learn / bridged deployment it also learns `{inner MAC → outer endpoint
IP}` straight from that data plane. So if you can reach an endpoint's underlay IP
on UDP/6081 and you know (or can guess) a live VNI, you can:

- **put frames onto the overlay** as if you were a legitimate tenant host, and
- **poison the endpoint's forwarding table** so overlay traffic floods to *you*.

That is a data-plane foothold on the overlay segment. From there, the endgame is
the one Routopsy already does on any flat L2: **join the routing protocol running
across the overlay and inject a more-specific** to steal traffic. This chains the
two.

> **Background.** GENEVE is the newest member of the CERT/CC
> [VU#199397](https://kb.cert.org/vuls/id/199397) decapsulate-and-route family
> (CWE-290) — the same "endpoint decapsulates traffic from any source" flaw as
> GRE ([CVE-2024-7595](https://nvd.nist.gov/vuln/detail/CVE-2024-7595)), IP-in-IP
> ([CVE-2020-10136](https://nvd.nist.gov/vuln/detail/CVE-2020-10136)) and 6in4
> ([CVE-2025-23018](https://nvd.nist.gov/vuln/detail/CVE-2025-23018)), and the UDP
> sibling of the VXLAN flood-and-learn hijack (Shu-Hao Tung, *From Spoofing to
> Tunnelling*). In the cloud it is the fabric behind **AWS Gateway Load Balancer**,
> which GENEVE-encapsulates traffic to tenant security appliances on UDP/6081. See
> [Resources](Resources).

## The attack chain

| Step | Mode | What it does |
|---|---|---|
| **1. Scan** | `--geneve-scan` | Enumerate which VNIs a target endpoint serves; leak overlay host IP/MACs. |
| **2. Inject** | `--geneve-inject` | Prove an L3 foothold on the overlay (encapsulated ICMP), poison the victim FDB, and capture flooded traffic. |
| **3. Route** | `--geneve-connect` | Create a kernel GENEVE netdev on the overlay so the normal `--scan`/`--attack` engine can peer OSPF/BGP over it and inject a route. |

All three are **self-contained** modes driven over raw sockets — they need only
`--interface` (the underlay device) and root. None of them touches the DRP
`--scan`/`--attack` engine until step 3 hands off to it.

---

## 1. Scan — find live VNIs

A flood-and-learn endpoint answers a broadcast ARP for a host on a VNI it serves.
So Routopsy sweeps VNIs with a **GENEVE-encapsulated ARP probe** (protocol type
Transparent Ethernet Bridging) and watches for a reply, which also leaks the
responding overlay IP and MAC:

```bash
sudo -E uv run routopsy --interface eth0 \
     --geneve-scan 192.0.2.50 --geneve-overlay 10.123.123.0/24 --geneve-vni 1-100,5000
```
```
[+] VNI 5000 LIVE on udp/6081
    overlay host 10.123.123.1 (02:aa:bb:cc:dd:01)
```

- `--geneve-overlay` is the subnet you expect behind the endpoint. Routopsy ARPs
  for likely hosts in it (typically the `.1` gateway/SVI) — without it, an endpoint
  may decap your frame but have nobody to answer, so replies are far less likely.
- `--geneve-vni` takes a single VNI, a range, or a comma list (`5000`,
  `1-100,9000-9003`). Default `1-100`.
- `--geneve-port` defaults to **6081** (the IANA GENEVE port); narrow or widen it
  if an endpoint listens elsewhere.

> The probe forces a **unicast** inner source MAC (`02:…`). A random MAC can land
> on the multicast bit, and real endpoints drop multicast-source ARP and never
> reply — the same lesson the VXLAN scanner learned on physical hardware.

### Threat model

`--geneve-scan` is reconnaissance — it sends GENEVE-encapsulated ARP probes from an
arbitrary underlay source and watches for a decapsulated reply. It changes no state;
its value to a **defender** is that it *is* the exposure check — point it at your own
endpoint to see which VNIs answer an unsolicited frame.

| | |
|---|---|
| **Preconditions** | **IP reachability** to the endpoint's underlay address with **UDP/6081** permitted, and the ability to send crafted GENEVE (host root or `NET_RAW`). No VNI or key needed — enumerating live VNIs is the point. Knowing (or guessing) the overlay subnet helps, so a host exists to answer the probe. |
| **Trust boundary crossed** | Probes whether the endpoint decapsulates and answers a flood-and-learn frame from a source that is **not a fabric peer** — the underlay→overlay boundary. A reply means the overlay is permeable to unsolicited GENEVE. |
| **Blast radius** | Recon only — enumerates which VNIs the endpoint serves and leaks overlay host IP/MACs. No FDB change, no traffic redirected. It is the enabler for inject and route, not an impact in itself. |
| **Am I exposed?** | Does the endpoint answer GENEVE sourced from a non-fabric address? Is it **flood-and-learn / bridged** (no control-plane MAC pinning)? Is UDP/6081 reachable from anything but the known endpoints? A reply to this probe from a non-fabric source **is** the finding. |
| **Test it safely** | [Practice](#practice) below stands up a flood-and-learn GENEVE overlay you can scan. |
| **Fix it** | [Hardening](#hardening) below — a signalled control plane and filtering UDP/6081 to known endpoints make this scan come back empty. |

## 2. Inject — foothold, FDB poison, capture

Once a VNI is known, `--geneve-inject` works that single overlay (pass one
`--geneve-vni`):

```bash
# Prove reachability: encapsulated ICMP echo to the overlay gateway, capture the reply.
sudo -E uv run routopsy --interface eth0 --geneve-inject 192.0.2.50 \
     --geneve-vni 5000 --geneve-reach 10.123.123.1

# Poison the FDB (announce a victim's inner MAC as ours) and listen for what floods in.
sudo -E uv run routopsy --interface eth0 --geneve-inject 192.0.2.50 \
     --geneve-vni 5000 --geneve-overlay 10.123.123.0/24 \
     --geneve-poison 02:de:ad:be:ef:66 --geneve-listen 30
```

- **`--geneve-reach <ip>`** encapsulates an ICMP echo to an overlay IP and captures
  the reply — a clean L3 proof that you're on the segment. Defaults to the first
  host of `--geneve-overlay`.
- **`--geneve-poison <mac>`** announces that inner MAC as living behind *your*
  underlay IP, so the victim endpoint learns `MAC → you` and floods its traffic to
  you. Use a real victim host MAC, or `ff:ff:ff:ff:ff:ff` to pull
  broadcast/unknown-unicast.
- **`--geneve-listen <secs>`** passively captures the frames that then flood to you.

### Threat model

`--geneve-inject` turns a known VNI into **presence on the overlay segment**: an L3
reachability proof (`--geneve-reach`), or an FDB poison (`--geneve-poison`) that makes
the victim endpoint flood traffic to you. No routing adjacency yet (that is route), but
it reaches overlay hosts directly and can redirect live tenant traffic.

| | |
|---|---|
| **Preconditions** | Reachability + UDP/6081 + send capability (as for scan), plus a **known live VNI** (from scan). `--geneve-reach` needs an overlay IP that answers; `--geneve-poison` needs a victim inner MAC (or `ff:ff:ff:ff:ff:ff` for broadcast/unknown-unicast). |
| **Trust boundary crossed** | Places frames onto the overlay **as a tenant host** (reach) and rewrites the endpoint's `{MAC → endpoint IP}` forwarding table (poison). Crosses the underlay→overlay boundary *and* the data-plane MAC-learning trust the fabric extends to any decapsulated frame. |
| **Blast radius** | Reach = a foothold proof. Poison = the endpoint floods the victim MAC's (or all unknown-unicast/broadcast) traffic **to you across the whole VNI** — interception or blackhole of live tenant traffic on every site sharing the segment. The forged FDB entry persists until the endpoint re-learns or ages it; injection of the inner source is one-way unless you hold a return path. |
| **Am I exposed?** | The scan checks, **plus**: does the fabric let an underlay host rewrite FDB entries at all (flood-and-learn, no control-plane MAC pinning)? Is there any per-VNI source filtering, or does a decapsulated frame's claimed MAC move freely? |
| **Test it safely** | [Practice](#practice) below — the lab's endpoint learns `MAC → attacker` straight from the data plane, with no source check. |
| **Fix it** | [Hardening](#hardening) below — a signalled control plane (OVN/EVPN) learns MAC/IP over a control channel, so an endpoint won't accept a data-plane MAC move from an unknown peer. |

## 3. Route — peer a protocol across the overlay and inject

The foothold above is L2/L3 reachability. To actually **hijack routing**, Routopsy
gives the OS a *real* kernel GENEVE interface on the overlay, then lets its normal
weaponised FRR engine peer over it with **no engine changes** — the engine runs
`--net=host`, so a kernel GENEVE netdev on the host is just another interface to it.

```bash
# Create a kernel GENEVE netdev joined to VNI 5000, with an overlay IP.
sudo -E uv run routopsy --interface eth0 --geneve-connect 192.0.2.50 \
     --geneve-vni 5000 --geneve-local-ip 10.123.123.66/24
```
```
[+]gnv5000 is up with 10.123.123.66/24
[+]Now peer a routing protocol over the overlay, e.g.:
      sudo -E uv run routopsy --scan --attack --protocol ospf \
           --interface gnv5000 --target <overlay-neighbour> --inject <prefix>
```

Then attack the overlay neighbour exactly like any flat segment — the kernel
GENEVE netdev's name (`gnv5000`) is your `--interface`:

```bash
# e.g. inject a more-specific over BGP to the overlay peer:
sudo -E uv run routopsy --scan --attack --protocol bgp \
     --interface gnv5000 --target 10.123.123.1 --asn 65001 --inject 10.66.66.0/24

# tear the kernel GENEVE netdev back down when finished:
sudo -E uv run routopsy --geneve-connect 192.0.2.50 --geneve-vni 5000 --geneve-disconnect
```

### Two caveats worth knowing

- **Bare metal only.** Creating a kernel tunnel netdev **hard-hangs some virtio
  VMs** — the same lockup the VXLAN track hit on Debian/Kali guests under the lab
  hypervisor. Run `--geneve-connect` from a physical host (a laptop, a Pi on the
  segment). The data-plane `--geneve-scan`/`--geneve-inject` modes don't create a
  netdev and work fine from a VM. (A Linux GENEVE netdev is **point-to-point** — a
  single `remote` — and is **not** bound to an underlay `dev`; the kernel routes to
  the remote via the host table.)
- **Pick the protocol to match the victim.** Against an endpoint that **bridges**
  decapsulated traffic (e.g. a RouterOS-style device that puts the GENEVE netdev in
  a bridge), the device forwards your OSPF *multicast* hellos onto the bridge and
  even learns your MAC — but does **not** hand that bridged multicast up to its own
  OSPF process. **Unicast protocols sail through, so use BGP against such a victim.**
  OSPF-over-GENEVE is reliable between Linux/FRR endpoints (see the lab).

### Threat model

`--geneve-connect` elevates the data-plane foothold into a **routing adjacency**: a
kernel GENEVE netdev on the overlay lets Routopsy's weaponised engine peer OSPF/BGP
across it and inject a route — the same route hijack it does on any flat segment, now
reaching across the overlay.

| | |
|---|---|
| **Preconditions** | Everything inject needs, plus a **bare-metal host** to run the kernel GENEVE netdev (it hangs some virtio VMs) and an **internal routing speaker reachable across the overlay** to peer with. Against a bridging endpoint, use **BGP** (unicast) — its own OSPF process won't adjacency over bridged multicast. |
| **Trust boundary crossed** | Crosses the overlay's **routing-trust boundary** on top of the decap: once peered, the attacker is an accepted routing neighbour on the overlay segment and can originate prefixes. |
| **Blast radius** | Any prefix the overlay routing plane carries. A more-specific wins longest-prefix-match and **steals that traffic across every site on the overlay** — a persistent routing change, not single packets. Blackhole or on-path interception fabric-wide. |
| **Am I exposed?** | Does the overlay routing run **without authentication** (OSPF/BGP with no MD5/key)? Can any overlay member open an adjacency? Weak keys don't help ([Auth Cracking](Auth-Cracking)). |
| **Test it safely** | [Practice](#practice) below — OSPF rides the lab overlay between two FRR endpoints. |
| **Fix it** | [Hardening](#hardening) below — authenticate the overlay routing, move to a signalled control plane, and isolate the underlay so no untrusted host can stand up an endpoint in the first place. |

## Practice

The **[GENEVE overlay lab](Playground#containerlab-labs-drp)**
(`playground/containerlab/geneve/`) stands up two FRR endpoints stretching VNI
5000 over an IP underlay with **OSPF riding the overlay**, a client behind one
endpoint and a "DC" host behind the other — exactly the site-to-site-overlay
scenario this track attacks. It proves the overlay, the FDB MAC-learning (no
source check), the OSPF adjacency across the tunnel, and end-to-end reachability.
It runs on any GENEVE-capable Linux kernel.

> **Live-validated against a real kernel GENEVE VTEP.** Beyond the lab, the
> scan/inject chain was proven end-to-end against a genuine Linux kernel `geneve`
> netdev (not an emulator): `--geneve-scan` found the served VNI and leaked the
> overlay SVI's MAC/IP, `--geneve-inject` drew a real ICMP echo-reply back through
> the kernel decap, and the victim kernel **learned the spoofed overlay host** from
> the decapsulated frames — the unvalidated decapsulate-and-flood-and-learn flaw on
> a real stack.

## Hardening

- **Don't run flood-and-learn GENEVE on an untrusted underlay.** The whole attack
  rests on any host that can reach the endpoint's underlay IP being able to inject
  for a VNI. Keep the underlay on a dedicated, access-controlled transport, and
  **filter UDP/6081 to known endpoints**.
- **Use a signalled control plane.** Prefer an **OVN southbound / EVPN** control
  plane (control-channel MAC/IP learning) over data-plane flood-and-learn, so an
  endpoint won't accept frames or MAC moves from an unknown peer.
- **In the cloud, keep source/destination checks on.** GENEVE appliance paths (e.g.
  AWS Gateway Load Balancer targets) often require src/dst check **disabled** on the
  appliance ENI — that removes the anti-spoof control, so compartmentalise and
  monitor those instances.
- **Protect the overlay routing like any other.** OSPF/BGP running across the
  overlay is only as safe as its authentication — use protocol auth (and see
  [Auth Cracking](Auth-Cracking) for why weak keys don't help). A more-specific
  injected over the overlay wins longest-prefix-match just like on bare metal.

---

> Only test overlays and networks you are authorised to. FDB poisoning and route
> injection intercept and can blackhole live tenant traffic. See
> [Resources](Resources) for the GENEVE background and prior research.
