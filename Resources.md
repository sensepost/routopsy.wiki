# Resources

Background on Routopsy, the protocol specifications behind each attack, and the
tooling the labs are built on.

## Routopsy background

- [Routopsy – Hacking Routing with Routers](https://sensepost.com/blog/2020/routopsy-hacking-routing-with-routers/) — the SensePost blog post introducing Routopsy and the attack premise.
- **Black Hat USA 2020 Arsenal** — Routopsy was presented at Black Hat USA 2020; the blog post above links the talk material.
- [Source on GitHub](https://github.com/sensepost/routopsy).

## Protocol specifications

### Dynamic Routing Protocols (DRP)

| Protocol | Specification |
|----------|---------------|
| OSPFv2 | [RFC 2328](https://datatracker.ietf.org/doc/html/rfc2328) (keyed-MD5 auth in Appendix D) |
| RIPv2 | [RFC 2453](https://datatracker.ietf.org/doc/html/rfc2453); MD5 auth [RFC 2082](https://datatracker.ietf.org/doc/html/rfc2082) |
| EIGRP | [RFC 7868](https://datatracker.ietf.org/doc/html/rfc7868) (informational; Cisco) |
| IS-IS | [ISO/IEC 10589](https://www.iso.org/standard/30932.html) / [RFC 1195](https://datatracker.ietf.org/doc/html/rfc1195); HMAC-MD5 auth [RFC 5304](https://datatracker.ietf.org/doc/html/rfc5304) |
| BGP | [RFC 4271](https://datatracker.ietf.org/doc/html/rfc4271); TCP-MD5 signature [RFC 2385](https://datatracker.ietf.org/doc/html/rfc2385) |

### First-Hop Redundancy Protocols (FHRP)

| Protocol | Specification |
|----------|---------------|
| HSRP | [RFC 2281](https://datatracker.ietf.org/doc/html/rfc2281) (Cisco) |
| VRRP | [RFC 5798](https://datatracker.ietf.org/doc/html/rfc5798) |
| GLBP | Cisco-proprietary — no RFC. See Cisco's [First Hop Redundancy Protocols Configuration Guide](https://www.cisco.com/c/en/us/td/docs/ios-xml/ios/ipapp_fhrp/configuration/15-mt/fhp-15-mt-book.html). Wire format reverse-engineered from [Wireshark's GLBP dissector](https://www.wireshark.org/docs/dfref/g/glbp.html). |

### Cloud-native / Kubernetes BGP

| Topic | Reference |
|-------|-----------|
| Private ASNs | [RFC 6996](https://datatracker.ietf.org/doc/html/rfc6996) — reserved private AS ranges (16-bit `64512–65534`, 32-bit `4200000000–4294967294`) the CNI-node heuristic keys on |
| Calico BGP | [Calico BGP configuration](https://docs.tigera.io/calico/latest/networking/configuring/bgp) (BIRD peering; default AS `64512`, MD5 optional) |
| MetalLB BGP mode | [MetalLB BGP concepts](https://metallb.io/concepts/bgp/) — LoadBalancer pool + per-VIP `/32` advertisements |
| Cilium BGP | [Cilium BGP control plane](https://docs.cilium.io/en/stable/network/bgp-control-plane/) |
| Prior research | CyberArk, *[Attacking Kubernetes Clusters Through Your Network Plumbing: Part 2](https://www.cyberark.com/resources/all-blog-posts/attacking-kubernetes-clusters-through-your-network-plumbing-part-2)* — CNI BGP session hijacking, incl. a persistent-hijack flaw via BGP graceful restart (RFC 4724) in Calico, CVE-2021-26928 |

See **[Cloud-native / Kubernetes BGP](Kubernetes-BGP)** for how Routopsy
fingerprints and hijacks these sessions.

### VXLAN overlays

| Topic | Reference |
|-------|-----------|
| VXLAN | [RFC 7348](https://datatracker.ietf.org/doc/html/rfc7348) — the encapsulation (UDP/4789, 24-bit VNI) and the flood-and-learn data plane the attack abuses |
| EVPN control plane | [RFC 7432](https://datatracker.ietf.org/doc/html/rfc7432) — BGP-signalled MAC/IP learning, the hardening direction vs flood-and-learn |
| Prior research | Shu-Hao Tung, *From Spoofing to Tunnelling* (Black Hat USA 2025 / DEF CON 33 / HITCON 2025) — VXLAN data-plane hijack via FDB poisoning (no outer-src check), and [CVE-2025-6443](https://nvd.nist.gov/vuln/detail/CVE-2025-6443) |

See **[VXLAN overlay hijacking](VXLAN-Overlay)** for the scan → inject → route
chain Routopsy builds on top of this.

### GENEVE overlays

| Topic | Reference |
|-------|-----------|
| GENEVE | [RFC 8926](https://datatracker.ietf.org/doc/html/rfc8926) — the encapsulation (UDP/6081, 24-bit VNI, a base-header protocol type for Ethernet-`0x6558` or bare-L3 inner payloads) behind NSX-T, OVN/OVN-Kubernetes and OpenStack Neutron |
| Cloud fabric | **AWS Gateway Load Balancer** uses GENEVE (UDP/6081) to carry traffic to tenant security appliances; appliance ENIs with **source/dest check disabled** lose the anti-spoof control |
| Vulnerability | CERT/CC **[VU#199397](https://kb.cert.org/vuls/id/199397)** — the decapsulate-and-route family (CWE-290): endpoints decapsulate traffic from any source. Siblings: GRE [CVE-2024-7595](https://nvd.nist.gov/vuln/detail/CVE-2024-7595), IP-in-IP [CVE-2020-10136](https://nvd.nist.gov/vuln/detail/CVE-2020-10136), 6in4/SIT [CVE-2025-23018](https://nvd.nist.gov/vuln/detail/CVE-2025-23018) |
| Prior research | Shu-Hao Tung, *From Spoofing to Tunnelling* (Black Hat USA 2025 / DEF CON 33 / HITCON 2025) — the VXLAN flood-and-learn hijack GENEVE mirrors on UDP/6081 |

See **[GENEVE overlay hijacking](GENEVE-Overlay)** for the scan → inject → route
chain Routopsy builds on top of this.

### EVPN control plane

| Topic | Reference |
|-------|-----------|
| EVPN | [RFC 7432](https://datatracker.ietf.org/doc/html/rfc7432) — BGP MPLS-based Ethernet VPN: MAC/IP reachability signalled as MP-BGP routes (AFI 25 L2VPN / SAFI 70 EVPN), Type-2 (MAC/IP) and Type-3 (IMET). The control-plane alternative to flood-and-learn VXLAN |
| VXLAN data plane | [RFC 8365](https://datatracker.ietf.org/doc/html/rfc8365) — a network virtualization overlay (NVO3) using EVPN as the control plane for VXLAN, including the auto-derived Route Target and the VNI-in-label encoding |
| Session security | [RFC 5925](https://datatracker.ietf.org/doc/html/rfc5925) (TCP-AO) / TCP-MD5 — authenticating the BGP sessions the hijack relies on being open; MAC-mobility duplicate-address detection (RFC 7432 §15) bounds a flapping MAC |
| Prior research | The novel control-plane step Shu-Hao Tung's *From Spoofing to Tunnelling* (Black Hat USA 2025 / DEF CON 33 / HITCON 2025) leaves as future work after the data-plane VXLAN hijack |

See **[EVPN MAC hijacking](EVPN-MAC-Hijack)** for the control-plane recon → Type-2
MAC hijack this enables.

### GRE tunnelling

| Topic | Reference |
|-------|-----------|
| GRE | [RFC 2784](https://datatracker.ietf.org/doc/html/rfc2784) — the encapsulation (IP proto 47); [RFC 2890](https://datatracker.ietf.org/doc/html/rfc2890) — the optional key/sequence (a cleartext selector, not auth) |
| Vulnerability | [CVE-2024-7595](https://nvd.nist.gov/vuln/detail/CVE-2024-7595) / CERT/CC **VU#199397** — GRE endpoints decapsulate unvalidated GRE from any source (CWE-290). Siblings: IP-in-IP [CVE-2020-10136](https://nvd.nist.gov/vuln/detail/CVE-2020-10136), 6in4/SIT [CVE-2025-23018](https://nvd.nist.gov/vuln/detail/CVE-2025-23018) |
| Prior research | Mathy Vanhoef & Angelos Beitis (VU#199397 reporters); Shu-Hao Tung, *From Spoofing to Tunnelling* (Black Hat USA 2025 / DEF CON 33 / HITCON 2025) — the GRE companion to the VXLAN work above |

See **[GRE tunnel injection](GRE-Tunnelling)** for the scan → inject → connect
chain Routopsy builds on top of this.

### IP-in-IP tunnelling

| Topic | Reference |
|-------|-----------|
| IP-in-IP | [RFC 2003](https://datatracker.ietf.org/doc/html/rfc2003) — IPv4-in-IPv4 encapsulation (IP proto 4); outer IP header directly followed by the inner packet, **no shim header and no key** |
| Vulnerability | [CVE-2020-10136](https://nvd.nist.gov/vuln/detail/CVE-2020-10136) / CERT/CC **VU#199397** — endpoints decapsulate unvalidated IP-in-IP from any source (CWE-290). The keyless sibling of GRE [CVE-2024-7595](https://nvd.nist.gov/vuln/detail/CVE-2024-7595); 6in4/SIT [CVE-2025-23018](https://nvd.nist.gov/vuln/detail/CVE-2025-23018) is the IPv6-inner member |
| Prior research | Mathy Vanhoef & Angelos Beitis (VU#199397 reporters); Shu-Hao Tung, *From Spoofing to Tunnelling* (Black Hat USA 2025 / DEF CON 33 / HITCON 2025) — same decapsulate-and-route family as the GRE and VXLAN work above |

See **[IP-in-IP tunnel injection](IP-in-IP-Tunnelling)** for the scan → inject →
connect chain Routopsy builds on top of this — and the 6in4/SIT (proto 41, inner
IPv6, CVE-2025-23018) scan + inject + connect sibling documented on the same page.

### Layer-2 switching

| Protocol | Specification |
|----------|---------------|
| LLDP | [IEEE 802.1AB](https://standards.ieee.org/standard/802_1AB-2016.html) — Link Layer Discovery Protocol (TLV format, EtherType `0x88cc`, group MAC `01:80:c2:00:00:0e`) |
| STP / RSTP | [IEEE 802.1D](https://standards.ieee.org/standard/802_1D-2004.html) (STP) / [802.1w](https://standards.ieee.org/standard/802_1w-2001.html) (RSTP) — Bridge ID root election; BPDUs to `01:80:c2:00:00:00` |
| ARP | [RFC 826](https://datatracker.ietf.org/doc/html/rfc826) — Address Resolution Protocol; the unauthenticated cache update the MITM abuses |
| 802.1Q / VLAN | [IEEE 802.1Q](https://standards.ieee.org/standard/802_1Q-2018.html) — VLAN tagging; the native-VLAN-untagged trunk behaviour the double-tag hop abuses |
| Hardening | BPDU guard / root guard (STP); [Dynamic ARP Inspection](https://datatracker.ietf.org/doc/html/rfc3756) + DHCP snooping (ARP); edge-port LLDP disable; unused/tagged trunk native VLAN (802.1Q double-tagging) |

See **[Layer-2 switching attacks](Layer-2-Switching)** for LLDP recon, STP root
takeover and ARP MITM.

### SD-WAN & cloud fabrics

| Topic | Reference |
|-------|-----------|
| SD-WAN BGP overlay | [RFC 10090](https://www.rfc-editor.org/info/rfc10090) — *BGP Usage for SD-WAN Overlay Networks*; notes that IPsec (ESP) alone can't carry a per-VPN ID, so overlays wrap the inner packet in **GRE or VXLAN** to embed the SD-WAN VPN identifier |
| AWS Transit Gateway Connect | [AWS docs](https://docs.aws.amazon.com/vpc/latest/tgw/tgw-connect.html) — **GRE + BGP** to a tenant appliance (GRE has no keepalive; BGP keepalives stand in) |
| AWS Cloud WAN Connect | [AWS docs](https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-connect-attachment.html) — **GRE** or **`NO_ENCAP`** tunnel-less native-L3 BGP peering |
| Cisco Catalyst SD-WAN encapsulation | [Cisco docs](https://www.cisco.com/c/en/us/support/docs/routers/sd-wan/220314-configure-ipsec-and-gre-in-the-same-tunn.html) — each tunnel needs IPsec and/or GRE; GRE-only TLOCs and GRE TLOC-extensions are valid |

See **[SD-WAN & cloud fabrics](SD-WAN-and-Cloud-Fabrics)** for how Routopsy's GRE /
GENEVE / BGP attacks map onto each vendor and fabric.

## Tooling

- [containerlab](https://containerlab.dev/) — the lab framework the practice networks use.
- [FRRouting (FRR)](https://frrouting.org/) — the routing stack Routopsy weaponises and the labs' routers run.
- [scapy](https://scapy.net/) — packet crafting/parsing library Routopsy builds on.
- [John the Ripper (jumbo)](https://www.openwall.com/john/) — offline cracking of the exported `net-md5` / `tcp-md5` / `hsrp` / `eigrp` hashes.
- [hashcat](https://hashcat.net/hashcat/) — GPU cracking alternative for the same exported hashes.

## See also

- [DRP usage](DRP-Usage) · [FHRP usage](FHRP-Usage) · [Auth cracking](Auth-Cracking) · [Kubernetes BGP](Kubernetes-BGP) · [VXLAN overlay](VXLAN-Overlay) · [GENEVE overlay](GENEVE-Overlay) · [EVPN MAC hijack](EVPN-MAC-Hijack) · [GRE tunnelling](GRE-Tunnelling) · [IP-in-IP tunnelling](IP-in-IP-Tunnelling) · [Layer-2 switching](Layer-2-Switching) · [SD-WAN & cloud fabrics](SD-WAN-and-Cloud-Fabrics) · [Playground](Playground)

---

Only test networks you are authorised to.
