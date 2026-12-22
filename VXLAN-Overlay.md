# VXLAN overlay hijacking

VXLAN ([RFC 7348](https://datatracker.ietf.org/doc/html/rfc7348)) stretches an
L2 segment across an IP fabric by wrapping Ethernet frames in **UDP/4789**, keyed
by a 24-bit **VNI**. It is everywhere — data-centre fabrics, VMware NSX, site-to-site
overlays — and in its common **flood-and-learn** mode it has no control plane and
no authentication. A VTEP decapsulates *any* well-formed frame for a VNI it
serves **without checking the outer source IP**, and learns `{inner MAC → outer
VTEP IP}` straight from that data plane. So if you can reach a VTEP's underlay IP
and you know (or can guess) a live VNI, you can:

- **put frames onto the overlay** as if you were a legitimate tenant host, and
- **poison the VTEP's forwarding table** so overlay traffic floods to *you*.

That is a data-plane foothold on the stretched segment. From there, the endgame
is the one Routopsy already does on any flat L2: **join the routing protocol
running across the overlay and inject a more-specific** to steal traffic. This
chains the two.

> **Background.** The data-plane technique is from Shu-Hao Tung's *From Spoofing
> to Tunnelling* (Black Hat USA 2025 / DEF CON 33 / HITCON 2025) and
> [CVE-2025-6443](https://nvd.nist.gov/vuln/detail/CVE-2025-6443). Tung leaves
> "join OSPF/BGP across the hijacked overlay" as manual future work — that part
> is Routopsy's existing engine. See [Resources](Resources).

## The attack chain

| Step | Mode | What it does |
|---|---|---|
| **1. Scan** | `--vxlan-scan` | Enumerate which VNIs a target VTEP serves; leak overlay host IP/MACs. |
| **2. Inject** | `--vxlan-inject` | Prove an L3 foothold on the overlay (encapsulated ICMP), poison the victim FDB, and capture flooded traffic. |
| **3. Route** | `--vxlan-connect` | Create a kernel VTEP on the overlay so the normal `--scan`/`--attack` engine can peer OSPF/BGP over it and inject a route. |

All three are **self-contained** modes driven over raw sockets — they need only
`--interface` (the underlay device) and root. None of them touches the DRP
`--scan`/`--attack` engine until step 3 hands off to it.

---

## 1. Scan — find live VNIs

A flood-and-learn VTEP answers a broadcast ARP for a host on a VNI it serves. So
Routopsy sweeps VNIs with a **VXLAN-encapsulated ARP probe** and watches for a
reply, which also leaks the responding overlay IP and MAC:

```bash
sudo -E uv run routopsy --interface eth0 \
     --vxlan-scan 192.0.2.50 --vxlan-overlay 10.123.123.0/24 --vxlan-vni 1-100,5000
```
```
[+] VNI 5000 live on 192.0.2.50:4789
    overlay host 10.123.123.1 is-at 02:aa:bb:cc:dd:01
```

- `--vxlan-overlay` is the subnet you expect behind the VTEP. Routopsy ARPs for
  likely hosts in it (typically the `.1` gateway/SVI) — without it, a VTEP may
  decap your frame but have nobody to answer, so replies are far less likely.
- `--vxlan-vni` takes a single VNI, a range, or a comma list (`5000`,
  `1-100,9000-9003`). Default `1-100`.
- `--vxlan-port` probes both **4789** (IANA) and **8472** (the old Linux default)
  unless you narrow it.

> The probe forces a **unicast** inner source MAC (`02:…`). A random MAC can land
> on the multicast bit, and real VTEPs (Linux, RouterOS, hardware) drop
> multicast-source ARP and never reply — an early version missed live VNIs for
> exactly this reason.

### Threat model

`--vxlan-scan` is reconnaissance — it sends VXLAN-encapsulated ARP probes from an
arbitrary underlay source and watches for a decapsulated reply. It changes no state;
its value to a **defender** is that it *is* the exposure check — point it at your own
VTEP to see which VNIs answer an unsolicited frame.

| | |
|---|---|
| **Preconditions** | **IP reachability** to the VTEP's underlay address with **UDP/4789** (and/or the legacy **8472**) permitted, and the ability to send crafted VXLAN (host root or `NET_RAW`). No VNI or key needed — enumerating live VNIs is the point. Knowing (or guessing) the overlay subnet helps, so a host exists to answer the probe. |
| **Trust boundary crossed** | Probes whether the VTEP decapsulates and answers a flood-and-learn frame from a source that is **not a fabric peer** — the underlay→overlay boundary. A reply means the overlay is permeable to unsolicited VXLAN. |
| **Blast radius** | Recon only — enumerates which VNIs the VTEP serves and leaks overlay host IP/MACs. No FDB change, no traffic redirected. It is the enabler for inject and route, not an impact in itself. |
| **Am I exposed?** | Does the VTEP answer VXLAN sourced from a non-fabric address? Is it **flood-and-learn** (no EVPN control plane)? Is UDP/4789 reachable from anything but the known VTEPs? A reply to this probe from a non-fabric source **is** the finding. |
| **Test it safely** | [Practice](#practice) below stands up a flood-and-learn overlay you can scan. |
| **Fix it** | [Hardening](#hardening) below — an EVPN control plane and filtering UDP/4789 to known VTEPs make this scan come back empty. |

## 2. Inject — foothold, FDB poison, capture

Once a VNI is known, `--vxlan-inject` works that single overlay (pass one
`--vxlan-vni`):

```bash
# Prove reachability: encapsulated ICMP echo to the overlay gateway, capture the reply.
sudo -E uv run routopsy --interface eth0 --vxlan-inject 192.0.2.50 \
     --vxlan-vni 5000 --vxlan-reach 10.123.123.1

# Poison the FDB (announce a victim's inner MAC as ours) and listen for what floods in.
sudo -E uv run routopsy --interface eth0 --vxlan-inject 192.0.2.50 \
     --vxlan-vni 5000 --vxlan-overlay 10.123.123.0/24 \
     --vxlan-poison 02:de:ad:be:ef:66 --vxlan-listen 30
```

- **`--vxlan-reach <ip>`** encapsulates an ICMP echo to an overlay IP and
  captures the reply — a clean L3 proof that you're on the segment. Defaults to
  the first host of `--vxlan-overlay`.
- **`--vxlan-poison <mac>`** announces that inner MAC as living behind *your*
  underlay IP, so the victim VTEP learns `MAC → you` and floods its traffic to
  you. Use a real victim host MAC, or `ff:ff:ff:ff:ff:ff` to pull
  broadcast/unknown-unicast.
- **`--vxlan-listen <secs>`** passively captures the frames that then flood to
  you.

### Threat model

`--vxlan-inject` turns a known VNI into **presence on the stretched segment**: an L3
reachability proof (`--vxlan-reach`), or an FDB poison (`--vxlan-poison`) that makes
the victim VTEP flood traffic to you. No routing adjacency yet (that is route), but it
reaches overlay hosts directly and can redirect live tenant traffic.

| | |
|---|---|
| **Preconditions** | Reachability + UDP/4789 + send capability (as for scan), plus a **known live VNI** (from scan). `--vxlan-reach` needs an overlay IP that answers; `--vxlan-poison` needs a victim inner MAC (or `ff:ff:ff:ff:ff:ff` for broadcast/unknown-unicast). |
| **Trust boundary crossed** | Places frames onto the overlay **as a tenant host** (reach) and rewrites the VTEP's `{MAC → VTEP IP}` forwarding table (poison). Crosses the underlay→overlay boundary *and* the data-plane MAC-learning trust the fabric extends to any decapsulated frame. |
| **Blast radius** | Reach = a foothold proof. Poison = the VTEP floods the victim MAC's (or all unknown-unicast/broadcast) traffic **to you across the whole VNI** — interception or blackhole of live tenant traffic on every site sharing the segment. The forged FDB entry persists until the VTEP re-learns or ages it; injection of the inner source is one-way unless you hold a return path. |
| **Am I exposed?** | The scan checks, **plus**: does the fabric let an underlay host rewrite FDB entries at all (flood-and-learn, no EVPN MAC pinning)? Is there any per-VNI source filtering, or does a decapsulated frame's claimed MAC move freely? |
| **Test it safely** | [Practice](#practice) below — the lab's VTEP learns `MAC → attacker` straight from the data plane, with no source check. |
| **Fix it** | [Hardening](#hardening) below — an EVPN control plane signals MAC/IP learning over BGP, so a VTEP won't accept a data-plane MAC move from an unknown peer. |

## 3. Route — peer a protocol across the overlay and inject

The foothold above is L2/L3 reachability. To actually **hijack routing**,
Routopsy gives the OS a *real* kernel VXLAN interface on the overlay, then lets
its normal weaponised FRR engine peer over it with **no engine changes** — the
engine runs `--net=host`, so a kernel VTEP on the host is just another interface
to it.

```bash
# Create a kernel VTEP joined to VNI 5000, with an overlay IP.
sudo -E uv run routopsy --interface eth0 --vxlan-connect 192.0.2.50 \
     --vxlan-vni 5000 --vxlan-local-ip 10.123.123.66/24
```
```
[+]vxlan5000 is up with 10.123.123.66/24
[+]Now peer a routing protocol over the overlay, e.g.:
      sudo -E uv run routopsy --scan --attack --protocol ospf \
           --interface vxlan5000 --target <overlay-neighbour> --inject <prefix>
```

Then attack the overlay neighbour exactly like any flat segment — the kernel
VTEP's name (`vxlan5000`) is your `--interface`:

```bash
# e.g. inject a more-specific over BGP to the overlay peer:
sudo -E uv run routopsy --scan --attack --protocol bgp \
     --interface vxlan5000 --target 10.123.123.1 --asn 65001 --inject 10.66.66.0/24

# tear the kernel VTEP back down when finished:
sudo -E uv run routopsy --vxlan-connect 192.0.2.50 --vxlan-vni 5000 --vxlan-disconnect
```

### Two caveats worth knowing

- **Bare metal only.** Creating a kernel VXLAN netdev **hard-hangs some virtio
  VMs** — it locks up both Debian and Kali guests under the lab hypervisor we
  tested. Run `--vxlan-connect` from a physical host (a laptop, a Pi on the
  segment). The data-plane `--vxlan-scan`/`--vxlan-inject` modes don't create a
  netdev and work fine from a VM.
- **Pick the protocol to match the victim.** Against a VTEP that **bridges**
  decapsulated traffic (e.g. MikroTik/RouterOS, which puts the VXLAN netdev in a
  bridge), the device forwards your OSPF *multicast* hellos onto the bridge and
  even learns your MAC — but does **not** hand that bridged multicast up to its
  own OSPF process. **Unicast protocols sail through, so use BGP against such a
  victim.** OSPF-over-VXLAN is reliable between Linux/FRR VTEPs (see the lab).
  Also note **RouterOS 7.20+ needs an explicit BGP instance** before a
  connection (`/routing/bgp/instance/add …` then `/routing/bgp/connection add
  instance=…`) — the old instance-less v7 syntax errors with *missing instance*.

### Threat model

`--vxlan-connect` elevates the data-plane foothold into a **routing adjacency**: a
kernel VTEP on the overlay lets Routopsy's weaponised engine peer OSPF/BGP across it
and inject a route — the same route hijack it does on any flat segment, now reaching
across the stretched overlay.

| | |
|---|---|
| **Preconditions** | Everything inject needs, plus a **bare-metal host** to run the kernel VTEP (it hangs some virtio VMs) and an **internal routing speaker reachable across the overlay** to peer with. Against a bridging VTEP, use **BGP** (unicast) — its own OSPF process won't adjacency over bridged multicast. |
| **Trust boundary crossed** | Crosses the overlay's **routing-trust boundary** on top of the decap: once peered, the attacker is an accepted routing neighbour on the stretched segment and can originate prefixes. |
| **Blast radius** | Any prefix the overlay routing plane carries. A more-specific wins longest-prefix-match and **steals that traffic across every site on the overlay** — a persistent routing change, not single packets. Blackhole or on-path interception cluster-wide. |
| **Am I exposed?** | Does the overlay routing run **without authentication** (OSPF/BGP with no MD5/key)? Can any overlay member open an adjacency? Weak keys don't help ([Auth Cracking](Auth-Cracking)). |
| **Test it safely** | [Practice](#practice) below — OSPF rides the lab overlay between two FRR VTEPs. |
| **Fix it** | [Hardening](#hardening) below — authenticate the overlay routing, move to an EVPN control plane, and isolate the underlay so no untrusted host can stand up a VTEP in the first place. |

## Practice

The **[VXLAN overlay lab](Playground#containerlab-labs-drp)**
(`playground/containerlab/vxlan/`) stands up two FRR VTEPs stretching VNI 5000
over an IP underlay with **OSPF riding the overlay**, a client behind one VTEP
and a "DC" host behind the other — exactly the site-to-site-overlay scenario
this track attacks. It proves the overlay, the FDB MAC-learning (no source
check), the OSPF adjacency across the tunnel, and end-to-end reachability.

## Hardening

- **Don't run flood-and-learn VXLAN on an untrusted underlay.** The whole attack
  rests on any host that can reach the VTEP's underlay IP being able to inject
  for a VNI. Keep the underlay on a dedicated, access-controlled transport.
- **Authenticate / control the tunnel.** Move to an **EVPN** control plane
  (BGP-signalled MAC/IP learning) instead of data-plane flood-and-learn, so a
  VTEP won't accept frames from an unknown peer, and filter UDP/4789 to known
  VTEPs. But note that only shifts the trust onto the BGP session — an
  unauthenticated EVPN fabric has its own, fabric-wide MAC hijack (see
  [EVPN MAC hijacking](EVPN-MAC-Hijack)); authenticate those sessions too.
- **Protect the overlay routing like any other.** OSPF/BGP running across the
  overlay is only as safe as its authentication — use protocol auth (and see
  [Auth Cracking](Auth-Cracking) for why weak keys don't help). A more-specific
  injected over the overlay wins longest-prefix-match just like on bare metal.

---

> Only test overlays and networks you are authorised to. FDB poisoning and route
> injection intercept and can blackhole live tenant traffic. See
> [Resources](Resources) for the VXLAN background and prior research.
