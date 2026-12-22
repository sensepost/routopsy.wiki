# Using Routopsy in an engagement

Operator-facing guidance: how to position Routopsy on a client network, the
scan → impact → crack → report workflow, and the scoping caveats that matter
because these attacks are **disruptive by design**.

> Routopsy inserts a real router into the routing domain or takes over a
> gateway. A bad inject or a gateway takeover can **black-hole production
> traffic**. Treat it as a maintenance-window / tightly-scoped activity on
> networks you are explicitly authorised to test — never fire it blind on a
> live client network.

## 1. Where it has to run

Routopsy drives the Linux routing stack, `iptables`, and host-networked Docker
containers, so it **must run on Linux as root** — see
[Installing and running](Routopsy). In practice that means one of:

- A **bridged Linux/Kali VM** on the target segment (most common).
- A **dropbox** — a NUC, laptop or Raspberry Pi running Linux, physically
  cabled to the segment.
- Bare-metal Linux on the segment.

macOS/Windows can't run the attacks (no Linux routing stack, and Docker
Desktop's `--network host` attaches to its internal VM, not your LAN). Drive
*from* a Mac/Windows box if you like, but Routopsy itself runs in the Linux VM.

### Getting the bridge right (Kali VM)

The single most common reason "it doesn't see anything" is the network bridge:

- **Bridge onto the right broadcast domain.** Routing/FHRP hellos (OSPF
  `224.0.0.5`, EIGRP, HSRP/GLBP multicast) are link-local — they do not cross a
  router. The VM must sit on the **same VLAN/segment** as the speakers, not
  behind NAT.
- **Allow promiscuous mode** on the hypervisor vSwitch (VMware *Promiscuous
  Mode: Accept*, VirtualBox *Allow All*) so you reliably receive the multicast
  and can inject with a spoofed source.
- **Prefer wired bridging.** Bridging over the host's Wi-Fi is unreliable — many
  APs drop frames whose source MAC isn't the associated client's. Use a
  USB-Ethernet adapter bridged to the VM, or a cabled dropbox.
- **Sanity check first:** `sudo tcpdump -ni eth0 'proto ospf or udp port 3222 or
  vrrp or tcp port 179'` — if you don't see hellos/OPENs, fix the bridge before
  touching Routopsy.
- **BGP is unicast** (TCP/179), not multicast: you must be an on-link peer the
  victim will accept (a configured neighbour or a permissive listen-range), and
  the scan has to catch an OPEN — use `--scan-timeout`.

## 2. The workflow

### Scan — find the weak speakers

```bash
sudo -E uv run routopsy --interface eth0 --protocol all --scan
# BGP is quiet unicast; give detection time to catch an OPEN:
sudo -E uv run routopsy --interface eth0 --protocol bgp --scan --scan-timeout 20
```

The scan fingerprints every speaker and marks which are **unauthenticated**
(directly attackable) versus authenticated (go to [cracking](Auth-Cracking)).
It also flags BGP speakers that look like [Kubernetes/CNI nodes](Kubernetes-BGP).
Add `--report report.html` to capture a client-ready
[visibility report](#3-reporting) of what the segment exposes.

### Impact — demonstrate, don't just assert

Pick the technique that matches the finding (all commands take `--target`):

| Finding | Command | Effect |
|---|---|---|
| Unauth DRP (OSPF/RIP/EIGRP/IS-IS/BGP) | `--inject <net>` | advertise a route and pull that network's traffic through you (MITM) — see [DRP usage](DRP-Usage#inject) |
| …and you want to terminate it | `--redirect <net>` | inject **+** DNAT the traffic onto a service you control |
| Intercept ingress to a host on your own subnet | `--inject-local`/`--redirect-local` | works even where ARP spoofing is mitigated (DAI/port security) — see [the local variants](DRP-Usage#local) |
| Unauth FHRP (HSRP/VRRP/GLBP) | `--protocol <proto> --attack` | win the election and **become the default gateway** — on-path for everything leaving the subnet ([FHRP usage](FHRP-Usage)) |
| Kubernetes/CNI BGP | `--hijack <pod CIDR \| LB pool \| VIP>` | steal cluster/service traffic with a more-specific ([Kubernetes BGP](Kubernetes-BGP)) |
| Flood-and-learn VXLAN overlay | `--vxlan-scan` → `--vxlan-inject` → `--vxlan-connect` | get onto a tenant VNI (no outer-src check), poison the VTEP FDB, then peer OSPF/BGP across the overlay and inject ([VXLAN overlay](VXLAN-Overlay)) |
| GENEVE overlay / AWS GWLB fabric | `--geneve-scan` → `--geneve-inject` → `--geneve-connect` | the UDP/6081 sibling (NSX-T, OVN, AWS Gateway Load Balancer): get onto a tenant VNI (no outer-src check), poison the endpoint FDB, then peer OSPF/BGP across the overlay and inject ([GENEVE overlay](GENEVE-Overlay)) |
| EVPN-VXLAN fabric (control plane) | `--evpn-scan` → `--evpn-hijack` | peer the fabric's BGP EVPN (unauthenticated RR/leaf), map every host MAC/VNI/VTEP, then originate a Type-2 that re-homes a victim MAC onto your VTEP fabric-wide ([EVPN MAC hijack](EVPN-MAC-Hijack)) |
| Reach past a GRE endpoint | `--gre-scan` → `--gre-inject` → `--gre-connect` | if it decapsulates unvalidated GRE (CVE-2024-7595), inject into the network behind it — spoof a trusted internal source, or peer BGP over the decap and inject a route ([GRE tunnelling](GRE-Tunnelling)) |
| Reach past an IP-in-IP endpoint | `--ipip-scan` → `--ipip-inject` → `--ipip-connect` | the keyless sibling: if it decapsulates unvalidated IP-in-IP (CVE-2020-10136), inject behind it or peer BGP over the decap and inject a route ([IP-in-IP tunnelling](IP-in-IP-Tunnelling)) |
| Map the switch first (recon) | `--lldp-scan` | passively read the attached switch's identity, management IP and VLANs — no frame sent ([Layer-2 switching](Layer-2-Switching)) |
| Unauth STP segment | `--stp-takeover` | emit a superior BPDU to **become the root bridge** and bend L2 paths toward you (disruptive) ([Layer-2 switching](Layer-2-Switching)) |
| On-path without routing | `--arp-mitm` | ARP-poison a victim↔gateway path to intercept, with the peers written into the visibility `--report` ([Layer-2 switching](Layer-2-Switching)) |
| Reach an isolated VLAN | `--vlan-hop` | 802.1Q double-tag a frame (via the trunk native VLAN) to inject one-way into a VLAN you can't route to ([Layer-2 switching](Layer-2-Switching)) |
| SD-WAN edge or cloud transit fabric | *(maps to the above)* | position the GRE/GENEVE/BGP attacks onto SD-WAN edges (service-side routing adjacency, GRE-to-cloud) and cloud Connect/GWLB fabrics ([SD-WAN & cloud fabrics](SD-WAN-and-Cloud-Fabrics)) |

### Crack — turn an authenticated speaker into an attackable one

If a speaker uses MD5/HMAC auth, capture and export it for offline cracking,
then (on success) come back to the impact step:

```bash
sudo -E uv run routopsy --interface eth0 --protocol ospf --crack --john hashes.txt
john hashes.txt            # or hashcat with the matching mode
```

See [Auth cracking](Auth-Cracking) for the supported protocols and hash formats.

### Clean up

```bash
# DRP inject/redirect: remove the injected routes and iptables rules
sudo -E uv run routopsy ... --clean
```

FHRP takeovers restore the host's default route, IP-forwarding and SNAT rule on
exit automatically (whether the attack finishes, errors, or is signalled). Still
confirm the host's routing and `iptables -t nat -L` are clean before you leave.

## 3. Reporting

`--report` writes a self-contained HTML report in three states:

- **Accessible** — what you could already reach before the attack (the host
  routing table).
- **Reachable** — what became visible once the weaponised router peered in (the
  routes it learned). *This is the recon payoff* — everything the victim's
  routing process was willing to hand a brand-new peer.
- **Post-attack** — what you now originate or intercept after an inject/redirect.

The networks that are **reachable but weren't accessible** are the headline of
the finding: concrete proof of what the routing trust exposed. It drops straight
into a report appendix and frames the "authenticate your routing" conversation
with the client.

---

> Only test networks you are authorised to. See [Playground](Playground) to
> rehearse the whole workflow safely before you run it on a client.
