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
