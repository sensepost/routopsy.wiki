# GRE tunnel injection

GRE ([RFC 2784](https://datatracker.ietf.org/doc/html/rfc2784)) wraps an arbitrary
inner packet in a thin GRE header inside an outer IP packet (**IP protocol 47**). A
tunnel endpoint that receives a GRE packet decapsulates the inner packet and routes
it onward. The weakness — **[CVE-2024-7595](https://nvd.nist.gov/vuln/detail/CVE-2024-7595)**
/ CERT/CC **VU#199397** — is that many endpoints decapsulate **any** GRE packet
addressed to them **without checking that the outer source IP is their configured
tunnel peer** (CWE-290, authentication bypass by spoofing). So a host with mere IP
reachability to such an endpoint can:

- **inject an arbitrary inner packet into the network behind the endpoint**, as if
  it originated inside, and
- **reach an internal routing plane** that is otherwise unreachable from outside.

GRE's optional **key** ([RFC 2890](https://datatracker.ietf.org/doc/html/rfc2890))
is a 32-bit cleartext selector, **not** authentication — no key by default, and
where present it is spoofable. GRE is everywhere: site-to-site links, SD-WAN
underlays, cloud ingress (Cloudflare/AWS).

> **Background.** This is the GRE companion to the [VXLAN work](VXLAN-Overlay) from
> the same Shu-Hao Tung talk, *From Spoofing to Tunnelling* (Black Hat USA 2025 /
> DEF CON 33 / HITCON 2025). The flaw was reported by Mathy Vanhoef & Angelos
> Beitis (VU#199397); the same family covers IP-in-IP
> ([CVE-2020-10136](https://nvd.nist.gov/vuln/detail/CVE-2020-10136)) and
> 6in4/SIT ([CVE-2025-23018](https://nvd.nist.gov/vuln/detail/CVE-2025-23018)).
> Tung leaves "now join the routing protocol on the far side" as manual work —
> that part is Routopsy's existing engine. See [Resources](Resources).

## The attack chain

| Step | Mode | What it does |
|---|---|---|
| **1. Scan** | `--gre-scan` | Prove the endpoint decapsulates unvalidated GRE and routes the inner packet inward. |
| **2. Inject** | `--gre-inject` | Inject an inner packet into the far network — a live foothold, or a spoofed trusted internal source (one-way). |
| **3. Connect** | `--gre-connect` | Create a kernel GRE netdev to the endpoint so the normal `--scan`/`--attack` engine peers BGP over the decap and injects a route. |

All three are **self-contained** modes — they need only `--interface` (the
underlay device) and root, and don't touch the DRP `--scan`/`--attack` engine
until step 3 hands off to it.

---

## 1. Scan — does the endpoint decapsulate unvalidated GRE?

Routopsy wraps an ICMP echo in GRE, with the **inner source set to its own
(reachable) address** and the inner destination a host (or the endpoint's own
internal IP) behind the endpoint. If the endpoint decapsulates and routes, the
echo reply comes back to us **un-encapsulated** — the signature of
decapsulate-and-route:

```bash
sudo -E uv run routopsy --interface eth0 \
     --gre-scan 198.51.100.2 --gre-overlay 10.20.20.0/24
```
```
[+]198.51.100.2 decapsulates unvalidated GRE (CVE-2024-7595):
    inner target 10.20.20.1 -> 10.20.20.1 answered (no key)
    => you can inject inner packets into the network behind 198.51.100.2.
```

- `--gre-overlay` is the subnet you expect behind the endpoint; Routopsy probes
  its likely hosts (`.1`/`.254`). With zero knowledge, omit it and Routopsy probes
  the endpoint IP itself, or point `--gre-inner-target` at one internal IP.
- `--gre-key` tries a keyed endpoint (comma-separated 32-bit ints; no-key first,
  then each key). It is **not** a 32-bit brute-forcer.

### Threat model

`--gre-scan` is reconnaissance — it sends one GRE-wrapped echo whose inner source is
your own address and watches for the un-encapsulated reply. It changes no state; its
value to a **defender** is that it *is* the exposure check — point it at your own
endpoint to see exactly what an outsider sees.

| | |
|---|---|
| **Preconditions** | **IP reachability** to the endpoint's underlay address with GRE (proto 47) permitted, and the ability to send crafted GRE (host root or `NET_RAW`). Nothing else — no internal speaker, no key, no existing tunnel. |
| **Trust boundary crossed** | Probes whether the endpoint enforces *any* source validation on the underlay→interior boundary. A reply means the boundary is permeable to unsolicited GRE. |
| **Blast radius** | Recon only — no routes changed, no packets delivered to third parties. The exposure is informational: it confirms decapsulate-and-route and reveals that internal hosts answer. It is the enabler for inject and connect, not an impact in itself. |
| **Am I exposed?** | Does the endpoint answer GRE sourced from a non-peer? Is it keyless, or running the catch-all `gre0`/`gretap0` fallback? A reply to this probe from anything other than your configured peer **is** the finding. |
| **Test it safely** | [Practice](#practice) below stands up a vulnerable endpoint you can scan. |
| **Fix it** | [Hardening](#hardening) below — binding the tunnel to its peer and dropping the `gre0` catch-all makes this scan come back empty. |

### Defeating source validation — `--gre-outer-src`

Not every endpoint is a blind catch-all. Some appliances **source-validate the
decap**: they decapsulate a GRE packet only when its **outer source** matches the
configured tunnel peer, and silently drop everything else — so the scan above comes
back empty even though the endpoint *does* decapsulate-and-route for its real peer.
(RouterOS 7.x behaves this way: a GRE interface decapsulates only from the address
set as its `remote-address`, not Linux-style from anyone.)

`--gre-outer-src <peer-ip>` forges the **outer** source to that configured peer,
while the **inner** source stays your own reachable address so the decapsulated reply
still returns to you. The endpoint accepts the packet as if it came from its peer,
decapsulates it, and routes the inner packet inward:

```bash
# Endpoint decapsulates only from its configured peer 203.0.113.9.
# Forge that outer source; keep the inner source ours so the reply routes back.
sudo -E uv run routopsy --interface eth0 \
     --gre-scan 198.51.100.2 --gre-overlay 10.20.20.0/24 \
     --gre-outer-src 203.0.113.9
```

The same flag applies to `--gre-inject`. Because you are forging the outer source,
you need a position where that spoofed packet reaches the endpoint — on-path or
same-segment, or an egress that does not enforce BCP 38. **If a plain scan comes back
empty but you know (or can guess) the configured peer, retry with `--gre-outer-src`
before concluding the endpoint is not vulnerable** — source validation narrows who can
reach the decap, it does not fix decapsulate-and-route.

## 2. Inject — put a packet into the far network

Once the decap is confirmed, `--gre-inject` delivers an inner packet behind the
endpoint. The inner source is yours to set:

```bash
# Live foothold: your own source round-trips; --gre-listen confirms it.
sudo -E uv run routopsy --interface eth0 --gre-inject 198.51.100.2 \
     --gre-inner-target 10.20.20.11 --gre-listen 3

# Spoof a trusted internal source onto the far segment (one-way).
sudo -E uv run routopsy --interface eth0 --gre-inject 198.51.100.2 \
     --gre-inner-target 10.20.20.11 --gre-spoof-src 10.0.0.9
```

- With **your own address** as the inner source the probe round-trips —
  `--gre-listen <secs>` captures the reply and confirms a live foothold.
- **`--gre-spoof-src <ip>`** forges a trusted internal source: the packet appears
  inside the far network to originate from a host it trusts. This is **one-way**
  (replies route to the forged address, not to you), so capture inside the target
  to confirm delivery.

### Threat model

`--gre-inject` turns a confirmed decap into **packet delivery** behind the endpoint —
either a round-tripping foothold probe (your own inner source) or a one-way packet
forged from a **trusted internal source** (`--gre-spoof-src`). No routing adjacency
yet (that is connect), but it reaches internal hosts directly.

| | |
|---|---|
| **Preconditions** | Reachability + proto 47 + send capability (as for scan), plus a target inner address behind the endpoint. The spoofed-source variant needs **no return path** — it never expects a reply. |
| **Trust boundary crossed** | Places a packet into the interior that appears to originate inside — optionally from a host the interior trusts. Crosses the decap boundary *and*, with `--gre-spoof-src`, any source-IP trust the internal hosts extend to one another. |
| **Blast radius** | Any host the endpoint can route to internally. A foothold probe confirms reachability; the spoofed-source variant can reach internal services and **bypass ACLs or application trust keyed on an internal source IP** (one-way — no replies return to you). Single packets or streams, not a persistent routing change. |
| **Am I exposed?** | The endpoint checks from scan, **plus**: do internal services or ACLs trust by source IP, so a forged internal source is accepted? Is `rp_filter` loose on the endpoint and on the internal hosts? |
| **Test it safely** | [Practice](#practice) below — the lab's spoofed-source injection is received by a host inside the far segment. |
| **Fix it** | [Hardening](#hardening) below, plus reverse-path filtering and not trusting by internal source IP, so even a decapsulated packet with a forged source is dropped. |

## 3. Connect — peer a routing protocol over the decap

The injection above is scapy firing one-off packets. To **hijack routing**,
`--gre-connect` gives the OS a *real* kernel GRE tunnel to the endpoint and routes
the internal target through it, so Routopsy's weaponised FRR engine peers over the
decap with **no engine changes** (the engine runs `--net=host`, so the kernel GRE
netdev is just another interface to it):

```bash
# Kernel GRE tunnel to the endpoint, routing its internal BGP peer through it.
sudo -E uv run routopsy --interface eth0 --gre-connect 198.51.100.2 \
     --gre-route 10.20.20.1/32
```
```
[+]ropgre0 is up routing 10.20.20.1/32
```

Then peer BGP with the internal speaker — reachable **only** through the decap —
and inject a route exactly like any other target:

```bash
sudo -E uv run routopsy --scan --attack --protocol bgp \
     --interface eth0 --target 10.20.20.1 --asn 65066 --inject 10.66.66.0/24

# tear the kernel GRE tunnel back down when finished:
sudo -E uv run routopsy --gre-connect 198.51.100.2 --gre-disconnect
```

### The caveat worth knowing — use BGP, not OSPF

The endpoint has **no GRE tunnel back to you**, so a reachable internal speaker's
replies return to your underlay address **un-encapsulated** (off the tunnel
netdev). **TCP-based BGP tolerates this** — a session matches on the 4-tuple, not
the interface the reply lands on — so BGP is the reliable follow-through. OSPF's
interface-bound multicast adjacency does **not** form across that asymmetric path.
(Same "use BGP" outcome as [VXLAN](VXLAN-Overlay) step 3, for a different reason.)
Routopsy pins the tunnel route's preferred source to your underlay IP so the
internal speaker's replies return to an address the endpoint can route back to.

### Threat model

Scan and inject are reconnaissance and a one-shot foothold; `--gre-connect` is the
step that turns the decap into a **routing adjacency** behind the endpoint, so it
carries the real risk. For a defender, this is the block to reason about — where it
applies in your environment, how to tell if you're exposed, and what actually breaks
the chain.

| | |
|---|---|
| **Preconditions** | Three things, and the low bar is the point: (1) **IP reachability** to the endpoint's underlay address with GRE (proto 47) permitted — no credentials, no handshake; (2) a **reachable internal routing speaker** behind the endpoint to peer with; (3) the ability to **create a tunnel netdev** on the attacker side (host root, or a container with `NET_RAW`). You do **not** need to be the legitimate tunnel peer, know a GRE key, or tear down an existing tunnel. |
| **Trust boundary crossed** | The endpoint is the boundary between an untrusted underlay and a trusted interior. Unauthenticated GRE shows up on DC-to-DC and branch interconnects, SD-WAN underlays, cloud ingress/transit, legacy VPN concentrators, and lab/management overlays that were "temporary." The common shape: a device that terminates GRE **and** also speaks an IGP/BGP on its inside. |
| **Blast radius** | Whatever the internal speaker accepts. A single injected more-specific pulls internal traffic across the endpoint to the attacker (interception / MITM), or grants reachability into segments the ACLs never expected the outside to route to. It is a routing adjacency, so the radius is the **reachability of the routing domain behind the endpoint**, not one host. *Caveat:* the return path is asymmetric (the endpoint has no tunnel back), so replies come back un-encapsulated to the attacker's underlay IP — **TCP-based BGP tolerates this; interface-bound OSPF will not form adjacency across it.** In practice this is a BGP attack, not an OSPF one. |
| **Am I exposed?** | Check the GRE-terminating devices: (1) Does the interface accept proto 47 from **any** source, or only the configured peer? A keyless / catch-all `gre0` config is the red flag. (2) Is the tunnel **unauthenticated** — no IPsec underneath? (3) Is there an IGP/BGP process reachable on its **inside** with no neighbor authentication (TCP-MD5/TCP-AO off, permissive area/`ebgp` config)? (4) On a Linux endpoint, is `rp_filter` loose or off? A "yes" on (1)+(3) is the exploitable pair. |
| **Test it safely** | Reproduce the whole chain in containers — see [Practice](#practice) below (`playground/containerlab/gre/`). No kernel-VXLAN-style hazards here; GRE via iproute2 is safe to run on the lab VMs. |
| **Fix it** | See [Hardening](#hardening) below, ordered cheapest-first. The two that break the chain outright: **bind the tunnel to its peer and drop the `gre0` catch-all** (stops the decap), and **authenticate every internal routing adjacency** (stops the peering even if the decap still succeeds). |

## Practice

The **[GRE tunnel-injection lab](Playground#containerlab-labs-drp)**
(`playground/containerlab/gre/`) stands up two FRR sites joined by a GRE tunnel
with OSPF riding it, a host behind each, and an attacker on the underlay that is
**not** the tunnel peer. `r2` is the vulnerable endpoint (the catch-all `gre0`
fallback up, forwarding on) and also speaks BGP on its internal side — the plane
the attacker reaches only via the decap. The `WALKTHROUGH.md` runs the whole
chain: scan, a spoofed-source injection hostB receives, and a BGP session over
`--gre-connect` whose injected prefix `r2` installs.

## Hardening

- **Bind GRE tunnels to a specific peer and drop GRE from any other source.**
  Per-tunnel source checks (and disabling the catch-all `gre0`/`gretap0` fallback
  on Linux) defeat the whole attack — a strict point-to-point tunnel bound to a
  `remote` peer rejects a third-party source.
- **Filter IP protocol 47 at the perimeter** to only the known tunnel peers.
- **Prefer authenticated/encrypted tunnels** (IPsec-protected GRE) over bare GRE.
  A GRE key is a selector, not authentication.
- **Enable reverse-path filtering** so spoofed inner sources are dropped.
- **Protect the internal routing plane.** If the decap lands an attacker next to
  an internal BGP/OSPF speaker, that session is only as safe as its
  authentication — use protocol auth (see [Auth Cracking](Auth-Cracking)); an
  injected more-specific wins longest-prefix-match just like on bare metal.

---

> Only probe and inject into GRE endpoints you are authorised to test. Injection
> and route hijacking reach past a perimeter and can intercept or blackhole live
> traffic. See [Resources](Resources) for the GRE background and prior research.
