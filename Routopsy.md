# Installing and running Routopsy

## Requirements

Routopsy drives the Linux routing stack and `iptables` directly and deploys its
virtual routers as Docker containers, so it **must run on Linux as root** with a
working Docker daemon. (macOS/WSL can install the Python dependencies but cannot
run the attacks — no Linux routing stack or host networking.)

- Linux, run as `root`
- the `iptables` binary — iptables-nft or iptables-legacy both work; Routopsy
  shells out to it and follows the host's `update-alternatives` choice
- Docker (daemon running; your user must be able to reach the socket)
- Python 3.8+ (verified on 3.12 and 3.14)

`netifaces` is a C extension with no prebuilt wheels, so a build toolchain is
needed to install it.

### Debian / Ubuntu / Kali

```bash
sudo apt update
sudo apt install -y gcc python3-dev iptables docker.io docker-cli
```

> On Debian 13 (trixie) the `docker.io` package ships only the daemon — install
> `docker-cli` as well for the `docker` client. Older releases bundle both.

## Install

Routopsy is packaged with a `pyproject.toml` and a pinned `uv.lock`, so
[uv](https://docs.astral.sh/uv/) sets up a reproducible environment in one step —
no manual venv. [Install uv](https://docs.astral.sh/uv/getting-started/installation/),
then:

```bash
git clone https://github.com/sensepost/routopsy
cd routopsy/routopsy-toolkit
uv sync
```

This creates `.venv` with the exact locked dependencies and installs a `routopsy`
console command. Dependencies are pinned in `pyproject.toml` / `uv.lock` (netifaces
0.11.0, scapy 2.8.0, netaddr 1.3.0, docker 7.2.0, pyroute2 0.9.7, colorama 0.4.6).
Prefer pip? `pip install .` works too.

## Running

Run as root (raw sockets, route and iptables changes require it):

```bash
sudo -E uv run routopsy --interface <iface> [options]
```

`--help` prints the full usage and the ASCII banner.

### Flags

| Flag | Description |
|------|-------------|
| `--interface <iface>` | **Required.** Interface the attack is launched from. |
| `--scan` | Sniff for vulnerable routing/FHRP traffic and report targets. |
| `--attack` | Launch the attack against discovered targets (implies `--scan`). |
| `--protocol {ospf,eigrp,rip,vrrp,hsrp,bgp,isis,glbp} [...]` | Restrict scan/attack to these protocols (default: all). |
| `--target <id>` | The device with a vulnerable config to attack (from the scan). |
| `--inject <cidr> [...]` | Advertise/inject these networks (implies `--scan --attack`). |
| `--redirect <cidr> [...]` | Redirect this victim traffic to the attacker (adds DNAT). |
| `--inject-local <cidr> [...]` / `--redirect-local <cidr> [...]` | Local-subnet variants (see [DRP usage](DRP-Usage#local)). |
| `--count <n>` | Packets to capture while scanning (default 1; unlimited when `--scan-timeout` is set). |
| `--scan-timeout <s>` | Stop the scan after `<s>` seconds even if `--count` packets haven't arrived. **Use for BGP**, whose OPEN only appears on session (re)establishment. |
| `--attack-count <n>` | HSRP attack duration in packets (default 100). |
| `--password <pass>` | Password for protocols using crypto/plaintext auth. |
| `--path <dir>` | Where generated router configs are read/written (default `/tmp/config`). |
| `--clean` | Tear down containers, iptables rules and blackhole routes. |
| `--crack` | Offline-crack captured authentication (see [Auth cracking](Auth-Cracking)). Self-contained mode — no target/attack needed. |
| `--wordlist <file>` | Wordlist for `--crack`. Optional if only exporting with `--john`. |
| `--pcap <file>` | Crack packets from this pcap instead of capturing live. |
| `--john <file>` | Also write captured hashes as John the Ripper lines for GPU cracking. |
| `--report <file>` | Write a self-contained HTML network-visibility report (accessible vs reachable vs post-attack networks). |

**Always run `--clean` when you're done with an `--attack` / `--inject` /
`--redirect` command** to restore the host.

Next: [Using in an engagement](Using-Routopsy-in-an-Engagement) · [DRP usage](DRP-Usage) · [FHRP usage](FHRP-Usage) · [Auth cracking](Auth-Cracking) · [Playground](Playground)
