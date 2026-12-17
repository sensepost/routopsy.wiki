# BGP Inject (historical proof-of-concept)

> **Status: superseded, kept for reference.** `bgp_inject` is an early
> proof-of-concept and is **not** the way to attack a CNI cluster today — use the
> main toolkit's [`--protocol bgp` / `--hijack`](Kubernetes-BGP). It is preserved
> in [`bgp_inject/`](https://github.com/sensepost/routopsy/tree/master/bgp_inject)
> as a record of the idea, not as a maintained tool.

`bgp_inject` is a small C program that injects a route into a node's routing by
**reusing a running BIRD process's own BGP socket**. It `ptrace`-attaches to
BIRD, writes a hardcoded BGP UPDATE into its memory, and calls `sendto()` on the
file descriptor of an already-**established** BGP session:

```
sudo ./bin/socket_send <redirect_to_ip> <pitm_ip> <bird_PID> <FD>
```

## Why it's superseded

Its *only* conceptual edge is that it rides an existing session, so it sidesteps
TCP-MD5 and neighbour ACLs without opening its own peer. But its precondition is
**root code-execution on the node running BIRD** — and once you have that, the
`ptrace` dance is the weakest option available to you:

- `birdc configure` / edit `bird.cfg` and reload, or add a route via BIRD's own
  control socket;
- add kernel routes directly, or reconfigure Calico;
- stand up your own BGP speaker **from the node** — it already sits on the BGP
  segment — and use the maintained [`--hijack`](Kubernetes-BGP) path.

All of those are more reliable and more flexible than a single hardcoded-prefix
UPDATE that depends on the exact live FD and breaks on any BIRD version/arch
change or wherever `ptrace` is restricted (yama, seccomp, a dropped
`CAP_SYS_PTRACE` in a container).

It demonstrated a real idea — a compromised CNI node can inject into the routing
fabric — but the realistic, general attack is the **on-link rogue peer**, which
the main toolkit does properly. See **[Kubernetes BGP](Kubernetes-BGP)** for the
current approach and the full threat model.

## Build & run (if you want to reproduce the PoC)

```bash
git clone https://github.com/sensepost/routopsy
cd routopsy/bgp_inject
make
```

Find the BIRD PID (`ps aux | grep bird`) and the established session's FD
(`sudo lsof -p <pid>` → the `TCP …:bgp (ESTABLISHED)` rows), then:

```bash
# route traffic for 8.8.8.8 to the node you control (192.168.1.66), via FD 9
sudo ./bin/socket_send 192.168.1.66 8.8.8.8 17489 9
```

A successful run adds a host route on the targeted node pointing the victim
prefix at the attacker.
