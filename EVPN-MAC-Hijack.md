# EVPN MAC hijacking

A flood-and-learn [VXLAN](VXLAN-Overlay) overlay learns `{MAC → VTEP}` from the
data plane, with no authentication — which is exactly why that page's hardening
says *move to an EVPN control plane*. **EVPN**
([RFC 7432](https://datatracker.ietf.org/doc/html/rfc7432)) does that: VTEPs stop
learning from the wire and instead **advertise MAC/IP reachability to each other
as MP-BGP routes** (AFI 25 L2VPN / SAFI 70 EVPN), usually reflected by a spine
route-reflector. A **Type-2 (MAC/IP Advertisement)** route says "this MAC lives
behind me"; a **Type-3 (Inclusive Multicast Ethernet Tag)** route announces a VTEP.

That fixes the data-plane spoofing — and moves the trust to the **BGP session**.
And that session, inside a data-centre fabric, is very often **unauthenticated**
(no TCP-MD5/TCP-AO, and spines that accept a dynamic peer from the fabric subnet).
So if you can open a BGP EVPN session to the fabric — at the route-reflector or a
leaf that will peer you, the same **unauthenticated-adjacency** premise the rest of
Routopsy relies on — you can:

- **listen**, and the fabric hands you the entire overlay map (every host MAC/IP,
  its VNI, and the VTEP behind it); and
- **lie**: originate a Type-2 for a *victim's* MAC pointing at your own VTEP, and
  **every VTEP in the fabric re-installs `victim MAC → you`**.

That is the [VXLAN FDB poison](VXLAN-Overlay#2-inject--foothold-fdb-poison-capture)
again — but through the control plane, so it is **fabric-wide, signed into the
routing state, and needs no reachability to the data plane at all**.

> **Why this is its own page.** The VXLAN track attacks the *absence* of a control
> plane. This attacks the control plane you were told to deploy instead — the
> novel step Shu-Hao Tung's data-plane VXLAN work (see [Resources](Resources))
> leaves as future work.

## The attack chain

| Step | Mode | What it does |
|---|---|---|
| **1. Scan** | `--evpn-scan` | Peer the fabric's BGP EVPN **receive-only** and map the overlay — Type-2 reveals each host MAC/IP, VNI and VTEP; Type-3 enumerates the VTEPs. |
| **2. Hijack** | `--evpn-hijack` | Originate a Type-2 for a victim MAC pointing at your VTEP, so every VTEP installs `victim MAC → you` and tunnels that host's traffic to you. |

Both are **self-contained** — Routopsy speaks BGP EVPN directly over a raw TCP
socket (scapy has no EVPN NLRI support, so the NLRI is hand-built). BGP is
**TCP/179**, so unlike the overlay data-plane modes these take **no `--interface`**
— they peer an L3 address. They need no root unless you bind a privileged source.

---

## 1. Scan — map the overlay from the control plane

Point it at a route-reflector (or any speaker that will peer you) and present the
fabric AS. Routopsy opens the session, advertises **nothing**, and reports what the
fabric reflects back:

```bash
uv run routopsy --evpn-scan 10.0.0.254 --evpn-asn 65000 \
     --evpn-local-ip 10.0.0.66 --evpn-router-id 10.0.0.66
```
```
[+]EVPN session established
[+]Overlay map:
[+]VNIs: 10100
[+]VTEPs: 10.0.0.1, 10.0.0.2
[+]VTEPs advertising multicast (Type-3):
    10.0.0.1  rd 10.0.0.1:2
    10.0.0.2  rd 10.0.0.2:2
[+]Hosts learned (Type-2 MAC/IP):
    aa:c1:ab:fa:da:4a  ip -                         vni 10100  behind VTEP 10.0.0.1  (rd 10.0.0.1:2)
    aa:c1:ab:81:c5:44  ip -                         vni 10100  behind VTEP 10.0.0.2  (rd 10.0.0.2:2)
```

- `--evpn-asn` is the AS you present. For an **iBGP** fabric it must match the
  fabric AS, or the peer rejects the session on a remote-AS mismatch.
- `--evpn-local-ip` is the source the peer will accept the session from; it is also
  the default BGP router-id (override with `--evpn-router-id`).
- The listen window comes from `--scan-timeout` (default 20s).

Every host MAC it lists is a hijack target — its MAC, VNI and the VTEP it currently
sits behind are exactly the inputs step 2 needs.

### Threat model

`--evpn-scan` is reconnaissance — it opens a BGP EVPN session and listens,
advertising no routes. It changes no state; its value to a **defender** is that it
*is* the exposure check: if it establishes and returns an overlay map, an unknown
host just read your entire fabric's MAC/IP inventory from the control plane.

| | |
|---|---|
| **Preconditions** | **TCP/179 reachability** to a route-reflector or leaf, and a speaker that will **peer you** — an explicit neighbour, or (commonly) a spine with a permissive dynamic-peer range and no TCP-MD5/TCP-AO. The fabric **AS** (for iBGP); no key or VNI needed — enumerating the overlay is the point. |
| **Trust boundary crossed** | Tests whether the fabric opens its EVPN control plane to a session that is **not a configured, authenticated peer** — the fabric-membership boundary. An established session means an unauthenticated host is treated as a fabric VTEP. |
| **Blast radius** | Recon only — enumerates VNIs, VTEPs and every advertised host MAC/IP. No route originated, nothing redirected. It is the enabler for the hijack, not an impact in itself. |
| **Am I exposed?** | Does a spine/leaf accept a BGP EVPN session from a non-configured source? Is the session **unauthenticated** (no TCP-MD5/TCP-AO)? Can anything on the underlay reach TCP/179 on the RR? An established session from an unknown source **is** the finding. |
| **Test it safely** | [Practice](#practice) below peers the lab's spine route-reflector and maps the overlay. |
| **Fix it** | [Hardening](#hardening) below — authenticate the EVPN sessions and pin neighbours, so this scan never establishes. |

## 2. Hijack — originate a Type-2 for a victim MAC

Take a victim MAC, VNI and your own VTEP address from the scan, and originate the
lie. Routopsy peers the fabric, sends a **Type-3** registering you as a VTEP for the
VNI and a **Type-2** claiming the victim MAC lives behind your VTEP, then **holds the
session open** so the route stays installed:

```bash
uv run routopsy --evpn-hijack 10.0.0.254 --evpn-asn 65000 \
     --evpn-local-ip 10.0.0.66 --evpn-router-id 10.0.0.66 \
     --evpn-victim-mac aa:c1:ab:81:c5:44 --evpn-vtep 10.0.0.66 \
     --evpn-vni 10100 --evpn-mobility-seq 10 --evpn-hold-time 60
```
```
[+]EVPN session established
[+]Injected 2 UPDATE(s): aa:c1:ab:81:c5:44 now points at 10.0.0.66
[-]Holding the session open to keep the route installed. Ctrl-C (or the window elapsing) withdraws it.
```

On every other VTEP, the victim's MAC moves to your VTEP:

```
# before:  aa:c1:ab:81:c5:44  remote via 10.0.0.2   (the real leaf)
# during:  aa:c1:ab:81:c5:44  remote via 10.0.0.66  Remote Seq 10   (you)
```

- **`--evpn-vtep <ip>`** is the next-hop you advertise — where leaves will tunnel
  the hijacked MAC's traffic. It must be **reachable in the fabric underlay** (so the
  leaves can resolve it), and you must actually terminate VXLAN there to receive.
- **`--evpn-vni`** / **`--evpn-victim-mac`** come straight from the scan.
  `--evpn-victim-ip` optionally bundles a host IP into the Type-2 (MAC/IP); omit it
  for a MAC-only route.
- **`--evpn-mobility-seq <n>`** (default 1) must **out-rank the genuine route's**
  sequence (0 for a stable host) to win — RFC 7432's MAC-mobility rule prefers the
  higher number. Raise it if the real VTEP fights back.
- **`--evpn-rd`** defaults to `<router-id>:2`; keep it **distinct from the real
  VTEP's RD** so both routes coexist and mobility, not an implicit withdraw, decides.
- **`--evpn-hold-time <secs>`** (default 60) is how long the session is held open.
  The route is installed **only while the session is up** — when it drops (the window
  elapses or Ctrl-C), Routopsy's advertisement is withdrawn and the fabric reverts.
- **`--evpn-no-vtep-announce`** skips the Type-3 (send only the Type-2).

### Surgical by default, or a sticky DoS

By default the hijack is a **surgical interception**: it wins on sequence number
while the session holds, and the fabric **cleanly reverts** the MAC to the real VTEP
the moment you disconnect. **`--evpn-sticky`** instead sets the Type-2's static/sticky
bit: it pins the MAC harder, but it trips the fabric's **duplicate-address
detection** and **freezes the victim MAC fabric-wide** — a noisier, longer-lasting
denial of service that does **not** cleanly revert when you withdraw. Reach for it
only when a freeze is the goal.

### Threat model

`--evpn-hijack` originates a Type-2 route that re-homes a victim's MAC onto the
attacker's VTEP across the entire fabric — the control-plane analogue of the VXLAN
FDB poison, signed into the routing state rather than learned from a frame.

| | |
|---|---|
| **Preconditions** | Everything scan needs (peering + fabric AS), **plus** a known victim MAC + VNI (from scan), a next-hop VTEP address that is **reachable in the underlay** (and where you terminate VXLAN to actually receive), and a mobility sequence above the genuine route's. |
| **Trust boundary crossed** | Crosses the fabric's **control-plane origination trust**: an unauthenticated peer is allowed to *originate* MAC reachability, and every VTEP installs it. The receiving VTEPs extend to a BGP route the same trust the VXLAN page's victim extended to a decapsulated frame — only now fabric-wide and authenticated by nothing. |
| **Blast radius** | **Every VTEP** re-installs `victim MAC → attacker`, so unicast for that MAC is tunnelled to the attacker from **every site on the fabric** — on-path interception or blackhole of a live tenant host, cluster-wide. Persists as installed routing state while the session holds; `--evpn-sticky` escalates to a fabric-wide MAC freeze that outlives the session. |
| **Am I exposed?** | The scan check, **plus**: can an EVPN peer **originate** Type-2/Type-3 routes with no filtering or RPKI-equivalent on MAC origin? Is MAC-mobility / duplicate-address detection tuned to *lock* a flapping MAC (good) or to keep honouring the highest sequence (exploitable)? |
| **Test it safely** | [Practice](#practice) below — the lab leaf's MAC table moves to the attacker VTEP during the hijack and reverts on withdraw. |
| **Fix it** | [Hardening](#hardening) below — authenticate and pin the EVPN sessions so an unknown peer can never originate, and bound MAC mobility. |

## Practice

The **[EVPN-VXLAN fabric lab](Playground#containerlab-labs-drp)**
(`playground/containerlab/evpn/`) stands up a **leaf-spine fabric** — a spine acting
as an iBGP EVPN route-reflector, two leaf VTEPs running `advertise-all-vni`, an OSPF
underlay, and two hosts on VNI 10100 — exactly the modern data-centre overlay this
attacks. It ships **attack-ready**: the spine accepts a dynamic, unauthenticated
EVPN peer from the rogue-vantage subnet (the premise), and the rogue VTEP's loopback
is reachable in the underlay, so you can `--evpn-scan` the overlay and then
`--evpn-hijack` a host MAC and watch a real leaf's MAC table move to the attacker —
and cleanly revert when the session drops. The `WALKTHROUGH.md` has the full run.

## Hardening

- **Authenticate the EVPN sessions.** The whole attack rests on opening a BGP EVPN
  session the fabric accepts. Use **TCP-MD5 or TCP-AO** on every neighbour, and
  **pin explicit neighbours** — do not let a spine peer a dynamic range from the
  underlay. Then `--evpn-scan` never establishes and there is no session to originate
  from. (Weak keys don't help — see [Auth Cracking](Auth-Cracking).)
- **Isolate and filter the control plane.** Keep BGP EVPN on a dedicated,
  access-controlled underlay; filter **TCP/179** to the known RR/leaf addresses so an
  ordinary host can't reach it at all.
- **Bound MAC mobility.** Configure duplicate-address detection to **freeze** a MAC
  that flaps between VTEPs rather than endlessly honouring the highest sequence, so a
  mobility-sequence hijack trips an alarm and is pinned instead of winning.
- **Don't rely on EVPN as the whole answer.** Moving from flood-and-learn to EVPN
  fixes data-plane MAC spoofing but shifts the trust onto the BGP session — it is an
  improvement only if that session is authenticated and its origins are controlled.

---

> Only test fabrics and networks you are authorised to. Originating a Type-2 for a
> victim MAC intercepts and can blackhole live tenant traffic fabric-wide, and
> `--evpn-sticky` can freeze a MAC until an operator intervenes. See
> [Resources](Resources) for the EVPN and VXLAN background.
