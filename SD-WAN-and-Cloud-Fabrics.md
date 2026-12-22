# SD-WAN & cloud fabrics — positioning Routopsy

SD-WAN and cloud transit fabrics are **not new protocols** — they are target
*contexts* built on the routing and tunnelling protocols Routopsy already
attacks. A modern SD-WAN or cloud WAN looks impregnable from the outside
(IPsec overlays, DTLS/TLS control planes, orchestrators), but the attack surface
Routopsy cares about is the set of places these products **fall back to the
unauthenticated protocols** underneath: a BGP/OSPF adjacency on the service side,
a plain GRE or GENEVE data-plane tunnel keyed only by source IP, an overlay BGP
session with TCP-MD5 switched off.

This page maps Routopsy's existing capabilities onto real SD-WAN vendors and
cloud fabrics. **No new tooling** — every attack here is the DRP engine, the
[GRE track](GRE-Tunnelling), or the [VXLAN](VXLAN-Overlay) / [GENEVE](GENEVE-Overlay)
overlay track pointed at the right endpoint.

> **Position first.** None of this is a remote-internet attack. It assumes you
> already hold a vantage point: the service-side LAN behind an SD-WAN edge, an
> on-path position on a transport segment, or an under-defaulted cloud appliance
> (see each row). Routopsy does **not** break IPsec or a proprietary, authenticated
> control plane — it attacks the cleartext routing/tunnel layer those products
> expose alongside it.

## Where the attack surface actually is

Three recurring weak points, each a Routopsy attack you already have:

1. **Service-side routing adjacency.** An SD-WAN edge almost always speaks
   **BGP or OSPF to the customer LAN/CE** to learn local prefixes — unauthenticated
   far more often than the WAN overlay is. That LAN-facing adjacency is a classic
   on-segment [DRP](DRP-Usage) attack: establish an adjacency, inject a
   more-specific, pull traffic. No SD-WAN-specific code needed.
2. **Plain GRE / GENEVE data-plane tunnels.** Many fabrics carry data in **cleartext
   GRE or GENEVE** — GRE-to-cloud-security tunnels (Zscaler/Umbrella) keyed only by
   source IP, AWS Transit Gateway Connect GRE (which has *no tunnel keepalive*),
   AWS Gateway Load Balancer GENEVE. These are the **VU#199397 decapsulate-and-route**
   family: if the endpoint decaps from any source, the [GRE](GRE-Tunnelling) /
   [GENEVE](GENEVE-Overlay) tracks inject into the network behind it.
3. **Overlay BGP without authentication.** SD-WAN and cloud-WAN overlays increasingly
   run **BGP** for reachability (RFC 10090, *BGP Usage for SD-WAN Overlay Networks*),
   and TCP-MD5 / TCP-AO is commonly off. Where you can reach that BGP (on the
   transport segment, or over a decapsulated tunnel), it is a standard BGP hijack.

## SD-WAN vendors

| Vendor / product | Transport & control plane | Routopsy applicability |
|---|---|---|
| **Cisco Catalyst SD-WAN (Viptela)** | Each tunnel needs **≥1 of IPsec *or* GRE**; **GRE-only TLOCs are valid**, and a Layer-3 **TLOC extension is GRE**. Control plane = **OMP over DTLS/TLS** (authenticated). | **GRE-only / TLOC-extension paths → [GRE track](GRE-Tunnelling)** if the endpoint decaps unvalidated GRE. Service-side BGP/OSPF to the CE → [DRP](DRP-Usage). OMP itself is authenticated — leave it. |
| **Fortinet Secure SD-WAN** | **IPsec overlay + BGP** routing (hub route-reflector, or BGP-on-loopback / Dynamic BGP in 7.4+); ADVPN shortcuts. | The **IPsec is authenticated/encrypted — not a Routopsy target.** The **BGP** routing plane is: where you can reach it (service side, or a spoke/hub segment), it's a [BGP hijack](DRP-Usage#inject) if MD5 is off. |
| **VMware VeloCloud SD-WAN** | **VCMP (UDP/2426)** data plane + **IPsec**; proprietary, authenticated. In AWS it peers **native L3 BGP** to Cloud WAN (tunnel-less, below). | Overlay itself is **proprietary + authenticated → low value.** The value is the **BGP** it speaks to cloud fabrics and the CE — attack *that*, not VCMP. |
| **GRE-to-cloud security (Zscaler / Cisco Umbrella)** | Branch → cloud **plain GRE**, authenticated **only by source IP** (no crypto). | Textbook **VU#199397**: an on-path or same-egress position lets the [GRE track](GRE-Tunnelling) inject toward the branch's internal ranges (spoof the branch source with `--gre-outer-src`). |

## Cloud transit fabrics

| Fabric | Encapsulation & routing | Routopsy applicability |
|---|---|---|
| **AWS Transit Gateway Connect** | **GRE + BGP** to a tenant appliance (two BGP sessions per Connect peer, MP-BGP on inside CIDRs). GRE has **no keepalive** — BGP keepalives stand in. | Tenant-appliance side: if you are the appliance's segment (or have compromised near it), the **GRE is unauthenticated transport** and the **BGP** accepts what the appliance advertises → [GRE](GRE-Tunnelling) + [BGP hijack](DRP-Usage#inject). |
| **AWS Cloud WAN Connect** | **GRE** *or* **`NO_ENCAP` tunnel-less** — the tunnel-less form runs **native L3 BGP** directly to the core network, no encap at all. | Tunnel-less = **BGP straight to the fabric** with no tunnel to traverse: reach the peering subnet and it's a direct [BGP hijack](DRP-Usage#inject). GRE form = as TGW Connect above. |
| **AWS Gateway Load Balancer** | **GENEVE (UDP/6081)** to tenant security appliances; appliance ENIs run with **source/dest check disabled** (required for inline NAT/router/SD-WAN roles). | GENEVE decap surface → [GENEVE track](GENEVE-Overlay). The disabled src/dst check **removes the anti-spoof control**, so a mis-scoped appliance can be fed crafted GENEVE. |

> **Embedding the VPN/segment ID.** RFC 10090 notes that IPsec (ESP) alone can't
> carry a per-VPN identifier, so SD-WAN overlays wrap the inner packet in **GRE or
> VXLAN** to embed the SD-WAN VPN ID. Where Routopsy injects into such a fabric, the
> encapsulated VNI/key is what lands traffic in the right VRF — a natural future
> `--*-inject` option is to set that tag explicitly.

## What Routopsy does *not* do here

Be honest with the client about the boundary:

- **It does not break IPsec or a proprietary authenticated control plane.** Fortinet's
  IPsec, VeloCloud VCMP, and Cisco OMP are out of scope — don't claim otherwise.
- **It is not a remote-internet attack.** Every row assumes a position: the
  service-side LAN, a transport segment, or an under-defaulted cloud appliance.
- **Source validation narrows reachability, it doesn't fix the flaw.** A fabric that
  validates the outer source (RouterOS-style, and well-configured cloud appliances)
  can still be reached from an on-path or BCP38-free position with
  `--gre-outer-src` / `--ipip-outer-src` / `--sit-outer-src`.

## Hardening

- **Authenticate the routing, everywhere — including the service side.** TCP-MD5 /
  TCP-AO on every BGP session, OSPF auth on every area; the LAN-facing adjacency is
  the one teams forget. See [Auth Cracking](Auth-Cracking) for why weak keys don't help.
- **Don't carry data in cleartext GRE/GENEVE on an untrusted path.** Prefer IPsec for
  the data plane; where GRE/GENEVE is unavoidable (TGW Connect, GWLB), isolate the
  underlay and filter it to known endpoints.
- **Keep cloud anti-spoof controls on.** EC2 **source/dest check** stays enabled
  except on the specific appliance ENIs that require it; compartmentalise and monitor
  those instances.
- **Validate the tunnel outer source** where the platform allows it — it won't fix
  decapsulate-and-route, but it forces the attacker on-path.

---

> Only test fabrics and networks you are authorised to. Injecting into an SD-WAN or
> cloud transit fabric redirects live production traffic. See
> [Resources](Resources), [GRE tunnelling](GRE-Tunnelling),
> [GENEVE overlay](GENEVE-Overlay) and [DRP usage](DRP-Usage) for the underlying
> attacks this positioning maps onto.
