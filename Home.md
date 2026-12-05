# Routopsy wiki

Routopsy is a toolkit for attacking often-overlooked networking protocols —
Dynamic Routing Protocols (DRP) and First-Hop Redundancy Protocols (FHRP). Most
attacks use a weaponised "virtual router" (an [FRRouting](https://frrouting.org/)
container) rather than reimplementing each protocol, so Routopsy can establish a
real adjacency with a target and inject or redirect traffic.

## Contents

1. **[Routopsy](Routopsy)** — requirements, install, and the flag reference.
2. **[DRP usage](DRP-Usage)** — OSPF, RIP, EIGRP, IS-IS and BGP: scan, attack, inject, redirect, local.
3. **[FHRP usage](FHRP-Usage)** — HSRP and VRRP gateway takeover.
4. **[Playground](Playground)** — deliberately vulnerable labs (containerlab and Docker Compose) to practise against.
5. **[BGP Inject](BGP-Inject)** — the separate C tool for injecting routes on Kubernetes/Calico nodes.

## Supported protocols

| Class | Protocols |
|-------|-----------|
| DRP   | OSPFv2, RIPv2, EIGRP, IS-IS, BGP |
| FHRP  | HSRP (v1 & v2), VRRP |

> Only run Routopsy against networks you are authorised to test.
