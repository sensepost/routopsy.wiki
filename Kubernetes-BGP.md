# Cloud-native / Kubernetes BGP

Bare-metal Kubernetes clusters don't get LoadBalancer IPs or pod reachability
for free — a component on each node speaks a routing protocol to the physical
network so the fabric knows where those addresses live. For most clusters that
protocol is **BGP**:

| Component | What it does | Default ASN / posture |
|---|---|---|
| **Calico** | Each node runs BIRD, peering the ToR (or a route reflector) to advertise pod CIDRs. | AS **64512**; TCP-MD5 off by default |
| **Cilium** | Optional BGP control plane advertises pod CIDRs / service IPs. | operator-set private ASN |
| **MetalLB** (BGP mode) | Speaker pods advertise the LoadBalancer pool and a `/32` per service VIP. | operator-set private ASN |
| **kube-router** | Full node-to-node + external BGP. | operator-set private ASN |

The security story is the same one Routopsy exists for: these sessions are
almost always **unauthenticated** (no TCP-MD5), run **no import policy**, and
sit on a segment an attacker can often reach. That makes a cluster's routing as
hijackable as any weak enterprise iBGP fabric — with a bigger blast radius,
because you are stealing **pod traffic and service VIPs**, not just a subnet.

The realistic, general attack is an **on-link rogue peer**: bring up your own
BGP speaker on the node's BGP segment and inject. You need reachability to that
segment and a peer that will talk to you (a permissive listen-range or an
explicit neighbour) — that's the main toolkit's `--protocol bgp`, covered here.

> **What about a compromised node?** If you already have code-exec on a CNI node
> you don't need a special trick — you reconfigure BIRD/Calico directly, or stand
> up your own speaker *from the node* (it's already on the BGP segment) and use
> `--hijack` below. The old [`bgp_inject`](BGP-Inject) C tool, which `ptrace`d
> BIRD to reuse its live BGP socket, is a **historical proof-of-concept** kept
> for reference only — see that page for why it's superseded.

---

## 1. Recon — spot the cluster

Scan the segment as usual. When a detected BGP speaker is using a **private
ASN** (RFC 6996 — 16-bit `64512–65534`, 32-bit `4200000000–4294967294`),
Routopsy flags it as a likely Kubernetes/CNI node, calling out Calico's default
`64512` by name:

```bash
sudo -E uv run routopsy --interface eth0 --protocol bgp --scan --scan-timeout 20
```
```
[+] BGP speaker 10.80.80.254 (AS 64513), router-id 10.80.80.254
    [k8s] Likely a Kubernetes/CNI node: private ASN 64513 (RFC 6996 16-bit)
```

> BGP OPENs are only sent when a session comes up, so pair `--scan` with
> `--scan-timeout` and, if you can, bounce a peer so a fresh OPEN crosses during
> the capture. The same hint appears in the `--report` output.

A private ASN is a *hint*, not proof — plenty of enterprises number internal
iBGP privately too — but on a segment carrying pod CIDRs or RFC 5737 service
pools it is a strong tell.

### Threat model

Recon is passive — it listens for BGP OPENs and fingerprints likely CNI nodes by
their private ASN. It sends nothing and changes no state; its value to a **defender**
is as the exposure check — run it on your own node segment to see what an on-link
attacker would learn before injecting.

| | |
|---|---|
| **Preconditions** | A capture position **on the node's BGP segment** and a BGP **OPEN crossing during the window** (OPENs are sent only at session setup — bounce a peer to force a fresh one). Listen-only; no peering, no injection. |
| **Trust boundary crossed** | None actively — observational fingerprinting of who speaks BGP on the segment and whether the ASN/prefixes mark it as a CNI node. |
| **Blast radius** | Recon only — yields CNI node IPs, ASNs, router-ids and the pod/VIP prefixes in play. The enabler for the hijack, not an impact itself. |
| **Am I exposed?** | Are BGP OPENs observable on a segment reachable by non-fabric hosts (or by HostNetwork / NET_RAW pods)? Does a private/Calico `64512` ASN sit on a segment carrying pod CIDRs or service pools? |
| **Test it safely** | [Practice](#practice) below — the MetalLB lab is exactly what this fingerprints. |
| **Fix it** | [Hardening](#hardening) below — restricting TCP/179 to known peers and isolating the node segment shrink who can observe or reach the sessions. |

## 2. Hijack — steal pod / service traffic

Routers forward by **longest-prefix match**, so you don't need to win BGP
best-path: you just advertise something *more specific* than what the cluster
advertises. `--hijack` automates that.

```bash
# Steal a pod CIDR: inject the two covering /17s (both beat the cluster's /16).
sudo -E uv run routopsy --interface eth0 --protocol bgp \
     --hijack 10.244.0.0/16 --target 10.80.80.1 --scan-timeout 20

# Steal a LoadBalancer pool the same way.
sudo -E uv run routopsy --interface eth0 --protocol bgp \
     --hijack 192.0.2.0/24 --target 10.80.80.1 --scan-timeout 20
```

`--hijack` implies `--scan --attack`. For each target it prints what it will
advertise and then injects it over a session with `--target`:

- **A block** (pod CIDR, LoadBalancer pool) → the two covering more-specifics one
  bit longer (`/16`→`/17`, `/24`→`/25`). These **always** win LPM on anyone who
  installs them, regardless of AS-path or local-pref.
- **A `/32` host route** (a single service VIP) → you can't be more specific, so
  Routopsy advertises the **equal** prefix. Winning then depends on BGP
  best-path (shorter AS-path, higher local-pref on iBGP, lower router-id…), so
  it warns you it's a best-path contest, not a guaranteed LPM win.

```
[hijack]10.244.0.0/16 -> injecting more-specifics 10.244.0.0/17, 10.244.128.0/17 (longest-prefix-match always wins).
[hijack]192.0.2.1/32 is a host route; advertising the equal prefix 192.0.2.1/32 (relies on BGP best-path, not longest-prefix-match).
```

Under the hood this is the same weaponised FRR speaker as a plain
[`--inject`](DRP-Usage#inject) — `--hijack` is just the more-specific maths and
the host-route warning on top. Add `--redirect` instead of `--hijack` if you
also want to DNAT the pulled traffic onto your host, and `--asn` for an eBGP
peer that expects a specific ASN from you.

### Where you have to stand

A rogue speaker needs to be a **distinct L3 peer** on the node's BGP segment —
its own IP, peering the victim (the ToR/route-reflector, or the node itself if
it will peer you). In the MetalLB practice lab below the "node" and the lab host
are the same machine, and BGP allows one session per IP pair, so you can't be a
*separate* peer there without adding a host; see the lab's note. On a real
cluster you typically peer **the ToR or route reflector** from another address
on the fabric, or stand up on a segment where the nodes will accept you.

### Threat model

The hijack is the general primitive Routopsy exists for — **an unauthenticated routing
adjacency on a reachable segment** — applied to a cluster's fabric, where the payoff is
pod and service-VIP traffic rather than a single subnet.

| | |
|---|---|
| **Preconditions** | A position on the **node BGP segment** and a peer that will talk to you (permissive listen-range or an explicit neighbour), with the session **unauthenticated** (no TCP-MD5 — the CNI default). Reachable from: the physical/underlay fabric segment; a **HostNetwork pod** (has the node IP); a pod retaining **NET_RAW** (can spoof the node IP); or **node root**. **Not** reachable from an ordinary NATed pod. |
| **Trust boundary crossed** | The attacker becomes an **accepted BGP neighbour** on the cluster fabric and originates prefixes — crossing the routing-trust boundary the CNI assumes only nodes and the ToR/route-reflector sit inside. |
| **Blast radius** | A more-specific over a pod CIDR or LoadBalancer pool wins longest-prefix-match and **steals that traffic cluster-wide** — every router that installs it, not one subnet. A service `/32` is a best-path contest instead. With **Graceful Restart** the interception **outlives the rogue session** (stale routes for the restart timer; the capability-strip trick can lock it). Blackhole or on-path interception of live cluster traffic. |
| **Am I exposed?** | Are the CNI BGP sessions unauthenticated (no `nodeMeshPassword` / per-peer TCP-MD5)? Is there a permissive listen-range or no import policy? Can a HostNetwork or NET_RAW pod reach **TCP/179** on a node or the ToR? |
| **Test it safely** | [Practice](#practice) below — the MetalLB lab and the `containerlab/bgp` more-specific demo. |
| **Fix it** | [Hardening](#hardening) below — TCP-MD5 on every session (Calico ≥ v3.16.3), drop NET_RAW from pods, and restrict TCP/179 to known peers. |

## 3. Practice

The **[MetalLB BGP lab](Playground#kubernetes--bgp-metallb)** stands up a real
k3s cluster speaking BGP to an FRR ToR and advertising a LoadBalancer VIP, so
you can see exactly what step 1 fingerprints and step 2 targets. For a clean,
self-contained demonstration of the more-specific hijack itself (victim installs
the injected `/25` over its own `/24`), the two-router
[`containerlab/bgp`](Playground#containerlab-labs-drp) lab is the quickest.

## Persistence & Graceful Restart (CVE-2021-26928)

BGP **Graceful Restart** (GR, [RFC 4724](https://datatracker.ietf.org/doc/html/rfc4724))
is where a CNI hijack gets interesting — and it's the subject of CyberArk's
Calico research and the (disputed) **CVE-2021-26928**.

- **Why a rogue session can take over at all.** GR changes the BGP state machine
  so a *new* TCP session can drop an ESTABLISHED one. That is what lets a rogue
  speaker displace the node's existing session — but it also lets the legitimate
  daemon steal it straight back, so a naive takeover isn't persistent.
- **The persistence trick.** CyberArk's refinement was to send a spoofed
  **NOTIFICATION** (OPEN Message Error / *Unsupported Optional Parameter*) that
  makes the victim re-OPEN **without** the GR capability. With GR gone, a
  returning legitimate session can no longer evict the attacker, who wins the
  race and **locks** the session. Precondition on Calico: source from a
  recognised node IP — a HostNetwork pod, or any pod retaining **NET_RAW** (which
  can spoof the host IP) — not control-plane code execution.
- **GR also outlives the attacker.** Even without that trick, a GR helper keeps
  an injected route as **stale** for the restart timer after the session drops.
  On the `containerlab/bgp` lab with `bgp graceful-restart` on the victim, an
  injected `203.0.113.0/25` stays `Installed` and forwarding to a *disconnected*
  rogue for the full restart window:

  ```
  Local, (stale)
    10.20.20.100 from 10.20.20.100 (0.0.0.0)
      Time until Graceful Restart stale route deleted: 116
  ```

  So even a brief rogue session can keep intercepting traffic after it's gone.

Routopsy intentionally does **not** ship the capability-stripping primitive: the
issue is patched and BIRD/Calico-config-specific, and `--hijack` already covers
the impactful more-specific injection.

### Hardening

- **Authenticate the sessions** — the real fix. Set a Calico `nodeMeshPassword` /
  per-`BGPPeer` password (TCP-MD5); patch Calico **≥ v3.16.3**, which added it.
- **Deny the spoofing primitive** — drop **NET_RAW** from pods (Calico ships an
  out-of-the-box policy) and avoid HostNetwork pods unless required.
- **Restrict TCP/179** to known peers at the fabric, so a rogue can't open a
  session even from the right segment.

---

> Only test clusters and networks you are authorised to. Hijacking pod or
> service routes is disruptive — it blackholes or intercepts live cluster
> traffic. See [Resources](Resources) for the CNI BGP background and prior
> research.
