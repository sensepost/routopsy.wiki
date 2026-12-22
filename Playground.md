# Playground

Deliberately vulnerable networks that reproduce the configurations Routopsy
attacks, so you can practise safely on a host you control.

The **[containerlab](https://containerlab.dev/) labs** (`playground/containerlab/`)
are the recommended practice environment: a lab for every protocol, each putting
FRR routers (or a VXLAN overlay) on a shared host-bridge segment that Routopsy
sniffs and attacks from the host, with a step-by-step `WALKTHROUGH.md`. There is
also a Kubernetes BGP lab (see below).

> Only run these on a lab host you control — they stand up real routing/FHRP
> daemons with weak or no authentication.

## containerlab labs (DRP)

Requires [containerlab](https://containerlab.dev/install/) plus Docker and root.

| Lab | Protocol |
|-----|----------|
| `playground/containerlab/ospf/`  | OSPFv2 |
| `playground/containerlab/rip/`   | RIPv2 |
| `playground/containerlab/eigrp/` | EIGRP |
| `playground/containerlab/isis/`  | IS-IS |
| `playground/containerlab/bgp/`   | BGP (two routers, iBGP) |
| `playground/containerlab/vxlan/` | VXLAN overlay (two VTEPs, VNI 5000, **OSPF over the overlay**) — for [VXLAN overlay hijacking](VXLAN-Overlay) |
| `playground/containerlab/geneve/` | GENEVE overlay (two endpoints, VNI 5000/UDP 6081, **OSPF over the overlay**) — for [GENEVE overlay hijacking](GENEVE-Overlay) |
| `playground/containerlab/evpn/`   | EVPN-VXLAN fabric (leaf-spine, spine iBGP **EVPN route-reflector**, two leaf VTEPs `advertise-all-vni`, OSPF underlay, VNI 10100; a rogue peer the spine accepts) — for [EVPN MAC hijacking](EVPN-MAC-Hijack) |
| `playground/containerlab/gre/`   | GRE tunnel between two sites (**OSPF over the tunnel**, a vulnerable decap endpoint, an off-path attacker) — for [GRE tunnel injection](GRE-Tunnelling) |
| `playground/containerlab/ipip/`  | IP-in-IP tunnel between two sites (**OSPF over the tunnel**, a vulnerable `tunl0` decap endpoint that also speaks internal BGP, an off-path attacker) — for [IP-in-IP tunnel injection](IP-in-IP-Tunnelling) |
| `playground/containerlab/sit/`   | 6in4 tunnel between two sites (**OSPFv3 over the tunnel**, dual-stack underlay, a vulnerable `sit0` decap endpoint that also speaks internal IPv6 BGP, an off-path attacker) — for the [6in4/SIT scan · inject · connect](IP-in-IP-Tunnelling#6in4--sit--the-ipv6-inner-sibling) |
| `playground/containerlab/auth-cracking/` | OSPF/RIP/IS-IS/BGP, **authenticated** — for [auth cracking](Auth-Cracking) |

There are also containerlab **FHRP** labs. HSRP and GLBP have no open-source
daemon, so their "victim router" is a small scapy speaker emitting active
hellos — enough to exercise the scan and gateway takeover, but a crafted
speaker, not a real routing device:

| Lab | Protocol |
|-----|----------|
| `playground/containerlab/hsrp/` | HSRP (simulated active router) |
| `playground/containerlab/vrrp/` | VRRP |
| `playground/containerlab/glbp/` | GLBP (simulated AVG) |

Each lab's `deploy.sh` creates the host bridge containerlab needs (and puts the
host on the segment); `destroy.sh` tears it all down.

```bash
cd playground/containerlab/ospf
./deploy.sh        # prints the exact attack commands for this lab

# from routopsy-toolkit/, attack it:
sudo -E uv run routopsy --interface clabospf --protocol ospf --inject 10.66.66.0/24 --target 10.10.10.1

# confirm the injected route on the victim:
sudo docker exec clab-routopsyospf-r1 vtysh -c "show ip route ospf"
#   O>* 10.66.66.0/24 via 10.10.10.254, eth1

cd playground/containerlab/ospf && ./destroy.sh
```

See each lab's `WALKTHROUGH.md` for the full scan → inject → verify flow. The
`bgp/` lab also documents the scan-timing recipe (use `--scan-timeout` and bounce
a non-target peer so a fresh OPEN crosses during the sniff).

## Layer-2 switching labs

Labs for the [Layer-2 switching attacks](Layer-2-Switching) (LLDP recon, STP root
takeover, ARP MITM). Unlike the DRP/FHRP labs, the attacker here is a **node
inside the lab** running the routopsy image — you `docker exec` routopsy into it
rather than attacking from the host — because LLDP/STP are link-local and must be
exercised on an internal link. Build the image first:
`docker build -t routopsy -f routopsy-toolkit/Dockerfile routopsy-toolkit`.

| Lab | Protocol |
|-----|----------|
| `playground/containerlab/lldp/` | LLDP (802.1AB) — a switch advertising LLDP + an attacker on the link, decoded with `--lldp-scan` |
| `playground/containerlab/stp/`  | STP/RSTP — two Linux-bridge switches + an attacker foothold; `--stp-takeover` steals the root |
| `playground/containerlab/arp/`  | ARP MITM — victim, gateway, a server behind it + an attacker; `--arp-mitm` poisons the path and reports the intercepted peers |
| `playground/containerlab/vlan/` | VLAN hopping — two VLAN-filtering bridge switches on an 802.1Q trunk (native VLAN 1), attacker on VLAN 1, victim on VLAN 20; `--vlan-hop` double-tags a frame into VLAN 20 |

```bash
cd playground/containerlab/arp
./deploy.sh        # prints the exact attack commands for this lab

# ARP MITM + visibility report, from the attacker node:
sudo docker exec clab-routopsyarp-attacker \
  routopsy --arp-mitm --arp-victim 192.168.60.10 --arp-gateway 192.168.60.1 \
           --interface eth1 --scan-timeout 20 --report /tmp/arp-report.html

./destroy.sh
```

See each lab's `WALKTHROUGH.md` for the full flow and how to verify it (the ARP
cache flip, the STP root `root_id` change, the decoded LLDP neighbour).

## Kubernetes — BGP (MetalLB)

`playground/kubernetes/metallb-bgp/` stands up a real **k3s** cluster that speaks
BGP to an FRR top-of-rack router and advertises a LoadBalancer pool — the
cloud-native routing Routopsy fingerprints and attacks. See
[Cloud-native / Kubernetes BGP](Kubernetes-BGP) for the attack commands.

```bash
cd playground/kubernetes/metallb-bgp
./cluster-up.sh        # minimal k3s + MetalLB (runs the k3s installer as root — review first)
./deploy-fabric.sh     # clabk8s bridge (+ host IP) and the FRR ToR (AS 64512)
export KUBECONFIG=/etc/rancher/k3s/k3s.yaml
kubectl apply -f metallb-config.yaml   # BGPPeer -> ToR, pool 192.0.2.0/24
kubectl apply -f sample-service.yaml   # nginx behind a LoadBalancer service

# the ToR learns the pool and a /32 per service VIP over an Established session:
sudo docker exec clab-routopsyk8stor-tor vtysh -c "show bgp ipv4 unicast"
#   *> 192.0.2.0/24   10.80.80.254 ...      (the pool)
#   *> 192.0.2.1/32   10.80.80.254 ...      (the LoadBalancer service IP)

./destroy.sh                      # service, MetalLB config, ToR and bridge
/usr/local/bin/k3s-uninstall.sh   # remove k3s + MetalLB entirely
```

> **Lab host only.** This installs k3s (a systemd service) and rewrites the
> host's bridges/routing — use a throwaway VM you have console access to.
> Needs Docker, [containerlab](https://containerlab.dev/install/), ~1.5 GB free
> RAM and outbound internet. Requires MetalLB ≥ v0.16 on recent Kubernetes.
> In this lab the cluster node and the lab host are the same machine, so to run
> the Routopsy attack as a *separate* rogue peer, add a host on the `clabk8s`
> segment (or practise the hijack mechanics on the `containerlab/bgp` lab).

Full step-by-step in the lab's `WALKTHROUGH.md`.

See [DRP usage](DRP-Usage) and [FHRP usage](FHRP-Usage) for the attack commands.

> The repo also still carries the original plain-`docker compose` labs under
> `playground/DRP/` and `playground/FHRP/`. They are superseded by the
> containerlab labs above and are no longer documented here.
