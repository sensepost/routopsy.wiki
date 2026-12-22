# Routopsy wiki

Routopsy is a toolkit for attacking often-overlooked networking protocols —
Dynamic Routing Protocols (DRP) and First-Hop Redundancy Protocols (FHRP). Most
attacks use a weaponised "virtual router" (an [FRRouting](https://frrouting.org/)
container) rather than reimplementing each protocol, so Routopsy can establish a
real adjacency with a target and inject or redirect traffic.

**Background:** the attack premise is covered in the SensePost blog post and
Black Hat USA 2020 talk, [Routopsy – Hacking Routing with Routers](https://sensepost.com/blog/2020/routopsy-hacking-routing-with-routers/).

## Contents

1. **[Routopsy](Routopsy)** — requirements, install, and the flag reference.
2. **[Using in an engagement](Using-Routopsy-in-an-Engagement)** — bridged-VM setup and the scan → impact → crack → report workflow.
3. **[DRP usage](DRP-Usage)** — OSPF, RIP, EIGRP, IS-IS and BGP: scan, attack, inject, redirect, local.
4. **[FHRP usage](FHRP-Usage)** — HSRP, VRRP and GLBP gateway takeover.
5. **[Auth cracking](Auth-Cracking)** — recover keyed-MD5 / HMAC keys offline to attack *authenticated* speakers.
6. **[Kubernetes BGP](Kubernetes-BGP)** — fingerprint and hijack CNI (Calico/MetalLB/Cilium) BGP.
7. **[VXLAN overlay](VXLAN-Overlay)** — scan VNIs, poison a VTEP's FDB, and hijack routing across a flood-and-learn overlay.
8. **[GRE tunnelling](GRE-Tunnelling)** — inject into the network behind a GRE endpoint that decapsulates unvalidated GRE (CVE-2024-7595), then peer BGP over the decap.
9. **[IP-in-IP tunnelling](IP-in-IP-Tunnelling)** — the keyless sibling: inject behind an endpoint that decapsulates unvalidated IP-in-IP (CVE-2020-10136), then peer BGP over the decap; includes the 6in4/SIT IPv6-inner sibling (CVE-2025-23018, scan + inject + connect).
10. **[GENEVE overlay](GENEVE-Overlay)** — the UDP/6081 overlay behind NSX-T, OVN and AWS Gateway Load Balancer: scan VNIs, poison the endpoint FDB, and hijack routing across it (VU#199397 decapsulate-and-route family).
11. **[EVPN MAC hijack](EVPN-MAC-Hijack)** — the VXLAN *control* plane (RFC 7432, BGP-signalled MAC learning): peer the fabric's BGP EVPN to map the overlay, then originate a Type-2 route that re-homes a victim MAC onto your VTEP fabric-wide.
12. **[Layer-2 switching](Layer-2-Switching)** — LLDP recon, STP root-bridge takeover, ARP MITM and 802.1Q VLAN hopping on the switched segment.
13. **[Playground](Playground)** — deliberately vulnerable labs (containerlab and Docker Compose) to practise against.
14. **[BGP Inject](BGP-Inject)** — historical proof-of-concept C tool (superseded by the main BGP hijack; kept for reference).
15. **[Resources](Resources)** — background, protocol specs (RFCs) and the tooling the labs use.
16. **[SD-WAN & cloud fabrics](SD-WAN-and-Cloud-Fabrics)** — positioning guide: how the existing GRE/GENEVE/BGP attacks map onto real SD-WAN vendors (Cisco/Fortinet/VeloCloud, GRE-to-cloud) and cloud transit fabrics (AWS TGW Connect, Cloud WAN, Gateway Load Balancer).

## Supported protocols

| Class | Protocols |
|-------|-----------|
| DRP   | OSPFv2, RIPv2, EIGRP, IS-IS, BGP |
| FHRP  | HSRP (v1 & v2), VRRP, GLBP |
| Overlay | VXLAN (flood-and-learn: VNI scan, FDB poison, route hijack); GENEVE (RFC 8926, UDP/6081: VNI scan, FDB poison, route hijack — VU#199397 / AWS GWLB); EVPN (RFC 7432, BGP control plane: overlay recon + Type-2 MAC hijack); GRE tunnel injection (RFC 2784, CVE-2024-7595); IP-in-IP tunnel injection (RFC 2003, CVE-2020-10136) |
| L2 / switching | LLDP (802.1AB) recon, STP/RSTP (802.1D/802.1w) root takeover, ARP (RFC 826) MITM, 802.1Q VLAN double-tag hopping |

> Only run Routopsy against networks you are authorised to test.
