# IP-in-IP tunnel injection

IP-in-IP ([RFC 2003](https://datatracker.ietf.org/doc/html/rfc2003)) is the
simplest tunnel in the family: an outer IPv4 header (**IP protocol 4**) followed
**directly** by the inner IP packet — **no shim header, no key, nothing to
configure**. A tunnel endpoint that receives one decapsulates the inner packet and
routes it onward. The weakness —
**[CVE-2020-10136](https://nvd.nist.gov/vuln/detail/CVE-2020-10136)** / CERT/CC
**VU#199397** — is that many endpoints decapsulate **any** IP-in-IP packet
addressed to them **without checking that the outer source IP is a configured
tunnel peer** (CWE-290, authentication bypass by spoofing). So a host with mere IP
reachability to such an endpoint can:

- **inject an arbitrary inner packet into the network behind the endpoint**, as if
  it originated inside, and
- **reach an internal routing plane** that is otherwise unreachable from outside.

There is no key to try and no header to match — if the endpoint decapsulates
unvalidated IP-in-IP, reachability is the only precondition. On Linux the catch-all
fallback device is **`tunl0`** (the IP-in-IP analogue of GRE's `gre0`): if it is up
and forwarding is on, the host decapsulates proto-4 from any source.

> **Background.** This is the IP-in-IP member of the same decapsulate-and-route
> family as the [GRE](GRE-Tunnelling) and [VXLAN](VXLAN-Overlay) work, reported by
> Mathy Vanhoef & Angelos Beitis (VU#199397) and popularised by Shu-Hao Tung's
> *From Spoofing to Tunnelling* (Black Hat USA 2025 / DEF CON 33 / HITCON 2025).
> The family also covers GRE
> ([CVE-2024-7595](https://nvd.nist.gov/vuln/detail/CVE-2024-7595)) and 6in4/SIT
> ([CVE-2025-23018](https://nvd.nist.gov/vuln/detail/CVE-2025-23018), IPv6 inner).
> Tung leaves "now join the routing protocol on the far side" as manual work —
> that part is Routopsy's existing engine. See [Resources](Resources).

Routopsy also ships the full **scan → inject → connect** chain for the IPv6-inner
sibling, **6in4/SIT** — see the [6in4 / SIT section](#6in4--sit--the-ipv6-inner-sibling)
at the end of this page.

## The attack chain

| Step | Mode | What it does |
|---|---|---|
| **1. Scan** | `--ipip-scan` | Prove the endpoint decapsulates unvalidated IP-in-IP and routes the inner packet inward. |
| **2. Inject** | `--ipip-inject` | Inject an inner packet into the far network — a live foothold, or a spoofed trusted internal source (one-way). |
| **3. Connect** | `--ipip-connect` | Create a kernel IP-in-IP netdev to the endpoint so the normal `--scan`/`--attack` engine peers BGP over the decap and injects a route. |

All three are **self-contained** modes — they need only `--interface` (the
underlay device) and root, and don't touch the DRP `--scan`/`--attack` engine
until step 3 hands off to it. They mirror the [GRE modes](GRE-Tunnelling) exactly,
minus the key (IP-in-IP has none).

---

## 1. Scan — does the endpoint decapsulate unvalidated IP-in-IP?

Routopsy wraps an ICMP echo in an outer IP-in-IP header, with the **inner source
set to its own (reachable) address** and the inner destination a host (or the
endpoint's own internal IP) behind the endpoint. If the endpoint decapsulates and
routes, the echo reply comes back to us **un-encapsulated** — the signature of
decapsulate-and-route:

```bash
sudo -E uv run routopsy --interface eth0 \
     --ipip-scan 198.51.100.2 --ipip-overlay 10.20.20.0/24
```
```
[+]198.51.100.2 decapsulates unvalidated IP-in-IP (CVE-2020-10136):
    inner target 10.20.20.1 -> 10.20.20.1 answered.
    => you can inject inner packets into the network behind 198.51.100.2.
```

- `--ipip-overlay` is the subnet you expect behind the endpoint; Routopsy probes
  its likely hosts (`.1`/`.254`). With zero knowledge, omit it and Routopsy probes
  the endpoint IP itself, or point `--ipip-inner-target` at one internal IP.
- There is no key flag — IP-in-IP carries no selector, so a decapsulating endpoint
  is either open or it isn't.

### Threat model

`--ipip-scan` is reconnaissance — it sends one IP-in-IP-wrapped echo whose inner
source is your own address and watches for the un-encapsulated reply. It changes no
state; its value to a **defender** is that it *is* the exposure check — point it at
your own endpoint to see exactly what an outsider sees.

| | |
|---|---|
| **Preconditions** | **IP reachability** to the endpoint's underlay address with IP-in-IP (proto 4) permitted, and the ability to send crafted IP-in-IP (host root or `NET_RAW`). Nothing else — no internal speaker, no key (there is none), no existing tunnel. |
| **Trust boundary crossed** | Probes whether the endpoint enforces *any* source validation on the underlay→interior boundary. A reply means the boundary is permeable to unsolicited IP-in-IP. |
| **Blast radius** | Recon only — no routes changed, no packets delivered to third parties. The exposure is informational: it confirms decapsulate-and-route and reveals that internal hosts answer. It is the enabler for inject and connect, not an impact in itself. |
| **Am I exposed?** | Does the endpoint answer IP-in-IP sourced from a non-peer? On Linux, is the catch-all `tunl0` fallback up with forwarding on? A reply to this probe from anything other than your configured peer **is** the finding. |
| **Test it safely** | [Practice](#practice) below stands up a vulnerable endpoint you can scan. |
| **Fix it** | [Hardening](#hardening) below — binding the tunnel to its peer and dropping the `tunl0` catch-all makes this scan come back empty. |

### Defeating source validation — `--ipip-outer-src`

Not every endpoint is a blind catch-all. Some appliances **source-validate the
decap**: they decapsulate an IP-in-IP packet only when its **outer source** matches
the configured tunnel peer, and silently drop everything else — so the scan above
comes back empty even though the endpoint *does* decapsulate-and-route for its real
peer. (RouterOS 7.x behaves this way: an IP-in-IP interface decapsulates only from the
address set as its `remote-address`, not Linux-style from anyone.)

`--ipip-outer-src <peer-ip>` forges the **outer** source to that configured peer,
while the **inner** source stays your own reachable address so the decapsulated reply
still returns to you. The endpoint accepts the packet as if it came from its peer,
decapsulates it, and routes the inner packet inward:

```bash
# Endpoint decapsulates only from its configured peer 203.0.113.9.
# Forge that outer source; keep the inner source ours so the reply routes back.
sudo -E uv run routopsy --interface eth0 \
     --ipip-scan 198.51.100.2 --ipip-overlay 10.20.20.0/24 \
     --ipip-outer-src 203.0.113.9
```

The same flag applies to `--ipip-inject`. Because you are forging the outer source,
you need a position where that spoofed packet reaches the endpoint — on-path or
same-segment, or an egress that does not enforce BCP 38. **If a plain scan comes back
empty but you know (or can guess) the configured peer, retry with `--ipip-outer-src`
before concluding the endpoint is not vulnerable** — source validation narrows who can
reach the decap, it does not fix decapsulate-and-route.

## 2. Inject — put a packet into the far network

Once the decap is confirmed, `--ipip-inject` delivers an inner packet behind the
endpoint. The inner source is yours to set:

```bash
# Live foothold: your own source round-trips; --ipip-listen confirms it.
sudo -E uv run routopsy --interface eth0 --ipip-inject 198.51.100.2 \
     --ipip-inner-target 10.20.20.11 --ipip-listen 3

# Spoof a trusted internal source onto the far segment (one-way).
sudo -E uv run routopsy --interface eth0 --ipip-inject 198.51.100.2 \
     --ipip-inner-target 10.20.20.11 --ipip-spoof-src 10.0.0.9
```

- With **your own address** as the inner source the probe round-trips —
  `--ipip-listen <secs>` captures the reply and confirms a live foothold.
- **`--ipip-spoof-src <ip>`** forges a trusted internal source: the packet appears
  inside the far network to originate from a host it trusts. This is **one-way**
  (replies route to the forged address, not to you), so capture inside the target
  to confirm delivery.

### Threat model

`--ipip-inject` turns a confirmed decap into **packet delivery** behind the
endpoint — either a round-tripping foothold probe (your own inner source) or a
one-way packet forged from a **trusted internal source** (`--ipip-spoof-src`). No
routing adjacency yet (that is connect), but it reaches internal hosts directly.

| | |
|---|---|
| **Preconditions** | Reachability + proto 4 + send capability (as for scan), plus a target inner address behind the endpoint. The spoofed-source variant needs **no return path** — it never expects a reply. |
| **Trust boundary crossed** | Places a packet into the interior that appears to originate inside — optionally from a host the interior trusts. Crosses the decap boundary *and*, with `--ipip-spoof-src`, any source-IP trust the internal hosts extend to one another. |
| **Blast radius** | Any host the endpoint can route to internally. A foothold probe confirms reachability; the spoofed-source variant can reach internal services and **bypass ACLs or application trust keyed on an internal source IP** (one-way — no replies return to you). Single packets or streams, not a persistent routing change. |
| **Am I exposed?** | The endpoint checks from scan, **plus**: do internal services or ACLs trust by source IP, so a forged internal source is accepted? Is `rp_filter` loose on the endpoint and on the internal hosts? |
| **Test it safely** | [Practice](#practice) below — the lab's spoofed-source injection is received by a host inside the far segment. |
| **Fix it** | [Hardening](#hardening) below, plus reverse-path filtering and not trusting by internal source IP, so even a decapsulated packet with a forged source is dropped. |

## 3. Connect — peer a routing protocol over the decap

The injection above is scapy firing one-off packets. To **hijack routing**,
`--ipip-connect` gives the OS a *real* kernel IP-in-IP tunnel to the endpoint and
routes the internal target through it, so Routopsy's weaponised FRR engine peers
over the decap with **no engine changes** (the engine runs `--net=host`, so the
kernel IP-in-IP netdev is just another interface to it):

```bash
# Kernel IP-in-IP tunnel to the endpoint, routing its internal BGP peer through it.
sudo -E uv run routopsy --interface eth0 --ipip-connect 198.51.100.2 \
     --ipip-route 10.20.20.1/32
```
```
[+]ropipip0 is up routing 10.20.20.1/32
```

Then peer BGP with the internal speaker — reachable **only** through the decap —
and inject a route exactly like any other target:

```bash
sudo -E uv run routopsy --scan --attack --protocol bgp \
     --interface eth0 --target 10.20.20.1 --asn 65066 --inject 10.66.66.0/24

# tear the kernel IP-in-IP tunnel back down when finished:
sudo -E uv run routopsy --ipip-connect 198.51.100.2 --ipip-disconnect
```

### The caveat worth knowing — use BGP, not OSPF

The endpoint has **no IP-in-IP tunnel back to you**, so a reachable internal
speaker's replies return to your underlay address **un-encapsulated** (off the
tunnel netdev). **TCP-based BGP tolerates this** — a session matches on the
4-tuple, not the interface the reply lands on — so BGP is the reliable
follow-through. OSPF's interface-bound multicast adjacency does **not** form across
that asymmetric path. (Same "use BGP" outcome as [GRE](GRE-Tunnelling) step 3 and
[VXLAN](VXLAN-Overlay) step 3.) Routopsy pins the tunnel route's preferred source
to your underlay IP so the internal speaker's replies return to an address the
endpoint can route back to.

### Threat model

Scan and inject are reconnaissance and a one-shot foothold; `--ipip-connect` is the
step that turns the decap into a **routing adjacency** behind the endpoint, so it
carries the real risk. For a defender, this is the block to reason about — where it
applies in your environment, how to tell if you're exposed, and what actually breaks
the chain.

| | |
|---|---|
| **Preconditions** | Three things, and the low bar is the point: (1) **IP reachability** to the endpoint's underlay address with IP-in-IP (proto 4) permitted — no credentials, no handshake, **no key** (IP-in-IP has none); (2) a **reachable internal routing speaker** behind the endpoint to peer with; (3) the ability to **create a tunnel netdev** on the attacker side (host root, or a container with `NET_RAW`). You do **not** need to be the legitimate tunnel peer or tear down an existing tunnel. |
| **Trust boundary crossed** | The endpoint is the boundary between an untrusted underlay and a trusted interior. Unauthenticated IP-in-IP shows up on mobile-IP and legacy tunnels, 6in4/proto-41 brokers alongside it, cloud transit and appliance overlays, and lab/management tunnels that were "temporary." The common shape: a device that decapsulates IP-in-IP **and** also speaks an IGP/BGP on its inside. Because there is no key or header, a misconfigured `tunl0` is even easier to leave open than GRE. |
| **Blast radius** | Whatever the internal speaker accepts. A single injected more-specific pulls internal traffic across the endpoint to the attacker (interception / MITM), or grants reachability into segments the ACLs never expected the outside to route to. It is a routing adjacency, so the radius is the **reachability of the routing domain behind the endpoint**, not one host. *Caveat:* the return path is asymmetric (the endpoint has no tunnel back), so replies come back un-encapsulated to the attacker's underlay IP — **TCP-based BGP tolerates this; interface-bound OSPF will not form adjacency across it.** In practice this is a BGP attack, not an OSPF one. |
| **Am I exposed?** | Check the IP-in-IP-terminating devices: (1) Does the interface accept proto 4 from **any** source, or only the configured peer? On Linux, a catch-all `tunl0` up with forwarding on is the red flag. (2) Is the tunnel **unauthenticated** — no IPsec underneath? (3) Is there an IGP/BGP process reachable on its **inside** with no neighbor authentication (TCP-MD5/TCP-AO off, permissive area/`ebgp` config)? (4) Is `rp_filter` loose or off? A "yes" on (1)+(3) is the exploitable pair. |
| **Test it safely** | Reproduce the whole chain in containers — see [Practice](#practice) below (`playground/containerlab/ipip/`). No kernel-VXLAN-style hazards here; IP-in-IP via iproute2 is safe to run on the lab VMs. |
| **Fix it** | See [Hardening](#hardening) below, ordered cheapest-first. The two that break the chain outright: **bind the tunnel to its peer and drop the `tunl0` catch-all** (stops the decap), and **authenticate every internal routing adjacency** (stops the peering even if the decap still succeeds). |

## 6in4 / SIT — the IPv6-inner sibling

6in4 ([RFC 4213](https://datatracker.ietf.org/doc/html/rfc4213) configured tunnels,
the Linux `sit` driver) is the same flaw with an **IPv6** inner packet: an outer
IPv4 header (**IP protocol 41**) followed directly by an inner IPv6 packet, no shim
and no key. A vulnerable endpoint
(**[CVE-2025-23018](https://nvd.nist.gov/vuln/detail/CVE-2025-23018)**, the
IPv6-inner member of VU#199397) decapsulates proto-41 from any source and routes the
inner IPv6 onward. Routopsy ships the full **scan → inject → connect** chain for it —
`--sit-scan`, `--sit-inject` and `--sit-connect`, mirroring the `--ipip-*` modes with
ICMPv6 instead of ICMP and an IPv6 inner. The Linux catch-all fallback device is
`sit0` (not `tunl0`).

```bash
# Scan: does the endpoint decapsulate unvalidated 6in4 and route the inner IPv6?
sudo -E uv run routopsy --interface eth0 \
     --sit-scan 198.51.100.2 --sit-overlay 2001:db8:20::/64

# Inject a foothold (your own IPv6 source round-trips; --sit-listen confirms it) ...
sudo -E uv run routopsy --interface eth0 --sit-inject 198.51.100.2 \
     --sit-inner-target 2001:db8:20::11 --sit-listen 3

# ... or spoof a trusted internal IPv6 source onto the far segment (one-way):
sudo -E uv run routopsy --interface eth0 --sit-inject 198.51.100.2 \
     --sit-inner-target 2001:db8:20::11 --sit-spoof-src 2001:db8:10::11
```

### The one thing that differs from IP-in-IP — an IPv6 return path

The round-trip scan sets the inner IPv6 source to your own address and waits for the
un-encapsulated reply, so the endpoint's interior must be able to **route an IPv6
reply back to you** — a dual-stack underlay or a broker-assigned prefix, exactly what
a real 6in4 broker already provides. Without that return path the round-trip scan
sees nothing, though a one-way `--sit-spoof-src` inject still lands (capture inside
the target to confirm). The IPv6 **routing follow-through** is `--sit-connect`
(below): a kernel `sit` netdev so the engine peers IPv6 BGP over the decap, the 6in4
analogue of `--ipip-connect`. The same BGP-not-OSPFv3 return-path asymmetry applies.

### Threat model — `--sit-scan`

Same recon primitive as `--ipip-scan`, over proto 41 with an ICMPv6 echo. The
6in4-specific points:

| | |
|---|---|
| **Preconditions** | IPv4 reachability to the endpoint with proto 41 permitted and crafted-packet capability (host root / `NET_RAW`) — **plus an IPv6 source the interior can route back to** (dual-stack underlay / broker prefix). No key. |
| **Trust boundary crossed** | Probes whether the endpoint enforces source validation on the proto-41 underlay→IPv6-interior boundary. A reply means it is permeable to unsolicited 6in4. |
| **Blast radius** | Recon only — no state changed. Confirms decapsulate-and-route and that internal IPv6 hosts answer; the enabler for inject. |
| **Am I exposed?** | Does the endpoint answer 6in4 sourced from a non-peer? On Linux, is the catch-all `sit0` up with IPv6 forwarding on? A reply from anything other than your configured peer **is** the finding. |
| **Test it safely** | [Practice](#practice) below — the `sit/` lab stands up a vulnerable 6in4 endpoint on a dual-stack underlay. |
| **Fix it** | [Hardening](#hardening) below — bind the tunnel to its peer and drop the `sit0` catch-all. |

### Defeating source validation — `--sit-outer-src`

As with GRE and IP-in-IP, some appliances **source-validate the decap**: they
decapsulate a 6in4 packet only when its **outer (IPv4) source** matches the configured
tunnel peer, and silently drop everything else — so the `--sit-scan` above comes back
empty even though the endpoint *does* decapsulate-and-route for its real peer.
(RouterOS 7.x behaves this way: a 6in4 interface decapsulates only from the IPv4
address set as its `remote-address`.)

`--sit-outer-src <peer-ipv4>` forges the **outer IPv4** source to that configured peer,
while the **inner IPv6** source stays your own reachable address so the decapsulated
reply still returns to you:

```bash
# Endpoint decapsulates only from its configured IPv4 peer 203.0.113.9.
sudo -E uv run routopsy --interface eth0 \
     --sit-scan 198.51.100.2 --sit-overlay 2001:db8:20::/64 \
     --sit-outer-src 203.0.113.9
```

The same flag applies to `--sit-inject`. You need a position where the spoofed outer
source reaches the endpoint — on-path or same-segment, or an egress without BCP 38.
**If a plain `--sit-scan` is empty but you know the configured peer, retry with
`--sit-outer-src` before concluding the endpoint is not vulnerable.**

### Threat model — `--sit-inject`

Delivery of an inner IPv6 packet behind the endpoint — a round-tripping foothold
(your own IPv6) or a one-way packet forged from a trusted internal IPv6
(`--sit-spoof-src`).

| | |
|---|---|
| **Preconditions** | Reachability + proto 41 + send capability (as for scan), plus an inner IPv6 target behind the endpoint. The spoofed-source variant needs **no return path**. |
| **Trust boundary crossed** | Places an IPv6 packet into the interior that appears to originate inside — optionally from a host the interior trusts, crossing any IPv6 source-address trust (RA/ND, ACLs, application). |
| **Blast radius** | Any internal IPv6 host the endpoint routes to. A forged internal source can reach internal services and **bypass ACLs or application trust keyed on an internal IPv6** (one-way — no replies return to you). Single packets or streams, not a routing change. |
| **Am I exposed?** | The scan checks, **plus**: do internal IPv6 services or ACLs trust by source address, so a forged internal source is accepted? Is there IPv6 ingress filtering on the decapsulated path? |
| **Test it safely** | [Practice](#practice) below — the `sit/` lab's spoofed-source injection is received by a host inside site B. |
| **Fix it** | [Hardening](#hardening) below, plus IPv6 ingress filtering and not trusting by internal source address. |

### Routing follow-through — `--sit-connect`

`--sit-connect` gives the OS a real kernel 6in4 tunnel to the endpoint and routes an
internal IPv6 target through it, so Routopsy's engine peers **IPv6 BGP** over the
decap with no engine changes — the 6in4 analogue of
[`--ipip-connect`](#3-connect--peer-a-routing-protocol-over-the-decap).

```bash
# Kernel 6in4 tunnel to the endpoint, routing its internal IPv6 BGP peer through it.
sudo -E uv run routopsy --interface eth0 --sit-connect 198.51.100.2 \
     --sit-route 2001:db8:20::1/128
# [+]ropsit0 is up routing 2001:db8:20::1/128

# Then peer IPv6 BGP with the internal speaker and inject a prefix:
sudo -E uv run routopsy --scan --attack --protocol bgp \
     --interface eth0 --target 2001:db8:20::1 --asn 65066 --inject 2001:db8:66::/64

# tear the kernel 6in4 tunnel back down:
sudo -E uv run routopsy --sit-connect 198.51.100.2 --sit-disconnect
```

Routopsy pins the tunnel route's preferred source to your underlay IPv6, so the
internal speaker's replies return to an address the endpoint can route back to. The
endpoint has no tunnel back, so those replies arrive un-encapsulated — **TCP-based
IPv6 BGP tolerates this; interface-bound OSPFv3 will not form adjacency across it**
(the same "BGP yes, OSPF no" outcome as the IP-in-IP and GRE connects).

### Threat model — `--sit-connect`

Turns the decap into an **IPv6 routing adjacency** behind the endpoint — the step
that carries the real risk, as with the other connects.

| | |
|---|---|
| **Preconditions** | (1) IPv4 reachability to the endpoint with proto 41 permitted; (2) a reachable internal **IPv6** routing speaker behind it to peer with; (3) the ability to create a tunnel netdev on the attacker side (root / `NET_RAW`); (4) an underlay IPv6 the interior can route back to. No key. |
| **Trust boundary crossed** | The same underlay→interior boundary as scan/inject, now crossed as a routing peer: the device decapsulates 6in4 **and** speaks an IPv6 IGP/BGP on its inside. |
| **Blast radius** | The reachability of the IPv6 routing domain behind the endpoint, not one host. An injected more-specific pulls internal IPv6 traffic across the endpoint (interception / MITM) or opens segments the ACLs never expected the outside to reach. *Caveat:* the return path is asymmetric, so this is a **BGP** attack, not an OSPFv3 one. |
| **Am I exposed?** | Is the catch-all `sit0` up with IPv6 forwarding on, **and** is there an internal BGP/OSPFv3 speaker reachable on the inside with no neighbour authentication (TCP-AO/MD5 off, permissive config)? That pair is the exploitable one. |
| **Test it safely** | [Practice](#practice) below — the `sit/` lab's `r2` speaks internal IPv6 BGP; `--sit-connect` peers it and the injected prefix is installed. |
| **Fix it** | [Hardening](#hardening) below — bind the tunnel to its peer, drop the `sit0` catch-all, and authenticate every internal routing adjacency. |

## Practice

The **[IP-in-IP tunnel-injection lab](Playground#containerlab-labs-drp)**
(`playground/containerlab/ipip/`) stands up two FRR sites joined by an IP-in-IP
tunnel with OSPF riding it, a host behind each, and an attacker on the underlay
that is **not** the tunnel peer. `r2` is the vulnerable endpoint (the catch-all
`tunl0` fallback up, forwarding on, `rp_filter` off) and also speaks BGP on its
internal side — the plane the attacker reaches only via the decap. The
`WALKTHROUGH.md` runs the whole chain: scan, a spoofed-source injection hostB
receives, and a BGP session over `--ipip-connect` whose injected prefix
`10.66.66.0/24` `r2` installs.

The **6in4 lab** (`playground/containerlab/sit/`) is the IPv6-inner counterpart: two
FRR sites over a 6in4 `tun0` with **OSPFv3** riding it, on a **dual-stack underlay**
so the inner-IPv6 reply has a return path, and `r2` vulnerable via the catch-all
`sit0` with IPv6 forwarding on — `r2` also speaks internal IPv6 BGP (`2001:db8:20::1`),
the plane reached only via the decap. Its `WALKTHROUGH.md` runs the whole chain:
`--sit-scan`, a spoofed-source `--sit-inject` hostB receives, and an IPv6-BGP session
over `--sit-connect` whose injected prefix `2001:db8:66::/64` `r2` installs.

## Hardening

- **Bind tunnels to a specific peer and drop proto 4 (and 41) from any other
  source.** Per-tunnel source checks — and disabling the catch-all fallback devices
  on Linux (`ip link set tunl0 down` for IP-in-IP, `sit0 down` for 6in4, or don't
  load the `ipip`/`sit` modules at all) — defeat the whole attack: a strict
  point-to-point tunnel bound to a `remote` peer rejects a third-party source.
  Neither IP-in-IP nor 6in4 has a key to fall back on, so the source check is the
  only control.
- **Filter IP protocol 4 (and 41 for 6in4) at the perimeter** to only the known
  tunnel peers.
- **Prefer authenticated/encrypted tunnels** (IPsec) over bare IP-in-IP.
- **Enable reverse-path filtering** so spoofed inner sources are dropped.
- **Protect the internal routing plane.** If the decap lands an attacker next to
  an internal BGP/OSPF speaker, that session is only as safe as its
  authentication — use protocol auth (see [Auth Cracking](Auth-Cracking)); an
  injected more-specific wins longest-prefix-match just like on bare metal.

---

> Only probe and inject into IP-in-IP endpoints you are authorised to test.
> Injection and route hijacking reach past a perimeter and can intercept or
> blackhole live traffic. See [Resources](Resources) for the background and prior
> research.
