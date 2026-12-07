# FHRP usage

First-Hop Redundancy Protocol attacks cover **HSRP (v1 & v2)**, **VRRP** and
**GLBP**. The goal is a gateway takeover: become the active/master gateway so the
victims send their traffic through you.

All commands run as root from `routopsy-toolkit/`.

## Scan

Identify vulnerable HSRP/VRRP/GLBP speakers. Set `--interface`, `--scan`, a
`--count`, and `--protocol` (`hsrp`, `vrrp`, `glbp`, or any combination):

```bash
sudo .venv/bin/python main.py --interface eth0 --protocol hsrp vrrp glbp --scan
```

An unauthenticated advertisement (HSRP with no/weak auth, VRRP `authtype none`,
GLBP with no MD5) from the active gateway is reported as vulnerable, along with
the speaker's address and priority.

![FHRP scan](https://github.com/sensepost/routopsy/raw/master/docs/images/fhrp_scan.png)

## Attack

The attack sends higher-priority HSRP/VRRP messages so the attacker wins the
election and becomes the gateway for the targeted group.

### HSRP

Set `--interface`, `--attack`, `--target`, `--protocol hsrp`, and
`--attack-count` (how many HSRP hello packets to send — Routopsy cleans up and
restores the original state once this many have been sent):

```bash
sudo .venv/bin/python main.py --interface eth0 --protocol hsrp --attack --target <group-ip> --attack-count 100
```

After the attack the victims' default gateway points at the attacker (confirm
with a `traceroute` from a victim before and after).

### VRRP

Set `--interface`, `--attack`, `--target`, and `--protocol vrrp`. Routopsy
deploys a weaponised keepalived container that advertises a higher priority and
takes over the virtual IP:

```bash
sudo .venv/bin/python main.py --interface eth0 --protocol vrrp --attack --target <vrid-vip>
```

### GLBP

GLBP (Cisco, UDP/3222, multicast `224.0.0.102`) differs from HSRP/VRRP: a group
elects one **Active Virtual Gateway (AVG)** by priority, and the AVG owns the
group's virtual IP that clients use as their gateway. Winning the AVG election
means owning that gateway IP.

Set `--interface`, `--attack`, `--target` (the current AVG's address), and
`--protocol glbp`. Routopsy advertises itself as the Active gateway at the
maximum priority (255), plumbs the virtual IP locally so it answers ARP for it,
enables forwarding + SNAT, and points its own default route at the real gateway
so the victim's traffic is transparently relayed:

```bash
sudo .venv/bin/python main.py --interface eth0 --protocol glbp --attack --target <avg-ip> --attack-count 100
```

> GLBP is Cisco-proprietary and scapy has no GLBP layer, so Routopsy parses and
> crafts it on the wire by hand. The layout was validated against Wireshark/tshark's
> GLBP dissector.

Remember to `--clean` when finished.

---

The [Playground](Playground) ships a vulnerable VRRP master/backup network and a
simulated-GLBP lab to practise against.
