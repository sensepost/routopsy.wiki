# Playground

Deliberately vulnerable networks that reproduce the configurations Routopsy
attacks, so you can practise safely on a host you control. There are two sets:

- **[containerlab](https://containerlab.dev/) labs** (`playground/containerlab/`)
  — recommended for the DRPs. Each puts FRR routers on a shared host-bridge
  segment that Routopsy sniffs and attacks from the host, with a step-by-step
  `WALKTHROUGH.md`.
- **Docker Compose labs** (`playground/DRP/`, `playground/FHRP/`) — the original
  labs; still the home of the FHRP/VRRP lab.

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
sudo .venv/bin/python main.py --interface clabospf --protocol ospf --inject 10.66.66.0/24 --target 10.10.10.1

# confirm the injected route on the victim:
sudo docker exec clab-routopsyospf-r1 vtysh -c "show ip route ospf"
#   O>* 10.66.66.0/24 via 10.10.10.254, eth1

cd playground/containerlab/ospf && ./destroy.sh
```

See each lab's `WALKTHROUGH.md` for the full scan → inject → verify flow. The
`bgp/` lab also documents the scan-timing recipe (use `--scan-timeout` and bounce
a non-target peer so a fresh OPEN crosses during the sniff).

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

## Docker Compose labs

Requires Docker with the Compose v2 plugin (`docker compose`).

### DRP

```bash
git clone https://github.com/sensepost/routopsy
cd routopsy/playground/DRP
docker compose -f minilab.yml up -d
```

This builds a victim and a vulnerable FRR router (`frrouting/frr:v8.4.1`) running
OSPF, RIP and EIGRP with no authentication, across two networks
(`172.28.0.0/16` and `172.29.0.0/16`) so traffic interception can be observed.

![DRP playground](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp.png)

Point Routopsy at the interface facing the lab and run `--scan`, then
`--inject`/`--redirect`. Tear down with:

```bash
docker compose -f minilab.yml down
```

### FHRP (VRRP)

```bash
cd routopsy/playground/FHRP
./vulnerable_vrrp_network.sh up      # prefers `docker compose`, falls back to docker-compose
```

This builds VRRP master and backup containers (keepalived) sharing the virtual
IP `172.13.37.254`, plus a victim whose default gateway is that VIP — a gateway
takeover target for `--protocol vrrp`.

![FHRP playground](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_fhrp.png)

```bash
./vulnerable_vrrp_network.sh down
```

See [DRP usage](DRP-Usage) and [FHRP usage](FHRP-Usage) for the attack commands.
