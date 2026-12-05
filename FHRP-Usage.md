# FHRP usage

First-Hop Redundancy Protocol attacks cover **HSRP (v1 & v2)** and **VRRP**. The
goal is a gateway takeover: become the active/master router so the victims send
their traffic through you.

All commands run as root from `routopsy-toolkit/`.

## Scan

Identify vulnerable HSRP/VRRP speakers. Set `--interface`, `--scan`, a `--count`,
and `--protocol` (`hsrp`, `vrrp`, or both):

```bash
sudo .venv/bin/python main.py --interface eth0 --protocol hsrp vrrp --scan
```

An unauthenticated advertisement (HSRP with no/weak auth, VRRP `authtype none`)
is reported as vulnerable, along with the speaker's address and priority.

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

Remember to `--clean` when finished.

---

The [Playground](Playground) ships a vulnerable VRRP master/backup network to
practise against.
