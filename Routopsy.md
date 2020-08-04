## Prerequisites

1. [docker](https://www.docker.com/get-started)
2. [python3](https://www.python.org/downloads/)
3. [pip](https://pip.pypa.io/en/stable/installing/)
4. [virtualenv](https://virtualenv.pypa.io/en/latest/installation.html) - optional

## Installation and Setup

We recommend that you install routopsy within a [virtual environment](https://realpython.com/python-virtual-environments-a-primer/) so that any currently installed packages don't clash with the packages rotuopsy makes use of.

### With a virtual environment

1. `git clone https://github.com/sensepost/routopsy`
2. `virtualenv -p python3 env`
3. `source env/bin/activate`
4. `pip install -r requirements.txt`

### Without a virtual environment

1. `git clone https://github.com/sensepost/routopsy`
2. `pip install -r requirements.txt`

## Usage

When in doubt, `--help`

![](https://github.com/sensepost/routopsy/raw/master/docs/images/help.png)

### DRP 

1. [Scan](#Scan)
2. [Attack](#Attack)
3. [Inject](#Inject)
4. [Redirect](#Redirect)
5. [Local Attacks](#Local)

### Scan
The purpose of the scan module is to identify potential vulnerabilities and to build 'config templates' which will be used later to configure an instance of a [frrouting](https://frrouting.org/) docker container, should you chose to attack the protocol. Take note that the scan module will not build the container/perform any attacks, this is the vulnerability identification phase.

To perform a scan, set your `--interface`, specify the `--scan` flag and specify the amount of packets you want to scan with `--count`. 

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_scan.png)

A scan can be performed with/without the `--protocol` flag, and when negated all protocols are considered. If you would like to identify specific protocol/s you may specify one or many protocols.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_scan_3.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_scan_2.png)

As mentioned above the scan flag will build config templates and save them to `/tmp/config`, should the `--path` flag be negated. Feel free to inspect them :) The example below contains the necessary configuration required to join an identified OSPF process.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_config_template_example_1.png)

### Attack
**NB!** Remember to use the `--clean` flag when you are done with `--attack` commands.

The attack module will imply `--scan`, but will go one step further and mount the config templates into a [frrouting](https://frrouting.org/) docker container. The result of this is that Routopsy is able to establish a neighbor adjacency with an identified protocol and subsequently learns routing information which is automatically shared with the attackers host. This is achieved using docker host networking.

To perform an attack, set your `--interface`, specify the `--attack`, `--target` and `--count` flags. Notice that the `--target` flag has now been incudled. This is the routing device you have identified to be vulnerable. 

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_1.png)

A config template will be built and added to the routopsy-frr docker container. This can be confirmed by accessing the router shell using the `docker exec -it routopsy-frr vtysh` command. Any manual routing configuration can also be configured from this interface.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_2.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_3.png)

To verify that routing information has been learnt, the `show ip route` command can be specified within the router shell. It is also possible to filter the routing table for protocol specific routes by modifying the command slighty to `show ip route {protocol}`

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_4.png)

It is also possible to verify this by specifying the `route -n` command on the attacker machine. The routopsy-frr docker container is built using the docker host network, which results in DRP learnt routes installed into the host OS routing table.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_5.png)

At this point, you've learnt about some new hosts/networks and you can enumerate and attack from your host/attacker OS.

**NB!** Remember to use the `--clean` flag when you are done with `--attack` commands.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_6.png)

### Inject

**NB!** Remember to use the `--clean` flag when you are done with `--inject` commands.

The inject subcommand will imply `--attack`, which will subsequently imply `--scan` as well. As with attack, configuration templates will be mounted into a [frrouting](https://frrouting.org/) docker container. The `--inject` flag will also advertise networks into the relevant DRP. This is accomplished by creating a static route, redistributing that route into the relevant DRP, and finally allowing policy-based routing to route traffic onto the host OS's default gateway.

To perform an inject attack, set your `--interface`, `--target`, `--count`, `--protocol` and `--inject` flag, where the inject flag will be the host/network you want to perform a Person-in-the-Middle attack against.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_7.png)

The configuration template applied to the routopsy-frr docker container is shown below. You may have different requirements, and could then fall back to the `--attack` flag and configure the virtual router as you wish.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_8.png)

At this point you should be able to observe all traffic destined to 169.90.0.0/16.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_9.png)

**NB!** Remember to use the `--clean` flag when you are done with `--inject` commands.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_10.png)

### Redirect

**NB!** Remember to use the `--clean` flag when you are done with `--redirect` commands.

The only difference between the inject and redirect command is that an iptables DNAT rule is added. The rule prevents traffic to be routed towards the default gateway and terminates the connection on the attacker/host OS. This could be useful in a honeypot scenario, or perhaps when you would want to forward the traffic elsewhere using something like socat.

To perform a redirect attack, set your `--interface`, `--target`, `--count`, `--protocol` and `--redirect` flag, where the redirect flag will be the host/network you want to perform a Person-in-the-Middle attack against.

In the example below, a redirect attack is performed against the 1.3.3.0/24 network. A socat listener is configured on the attacker host which forwards traffic onto a SSH honeypot.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_11.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_12.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_13.png)

**NB!** Remember to use the `--clean` flag when you are done with `--redirect` commands.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_14.png)

### Local

**NB!** Remember to use the `--clean` flag when you are done with `--inject-local` or `--redirect-local` attacks.

The local variant of the inject and redirect flags manipulate how traffic enters the attackers local subnet. These attacks do not manipulate traffic flows originating from the attackers local subnet. This could be useful where typical PitM techniques have been mitigated. For example, you may not be able to ARP spoof a victim, but with this attack you would be able to redirect the victims return/ingress traffic destined to the local subnet. 

To perform a local attack, set your `--interface`, `--target`, `--count`, `--protocol` and `--inject-local` or `--redirect-local` flag followed by the host on your local subnet which you are attacking.

The example below demonstrates interception of traffic sourced from 10.0.6.0/24 destined to a host on the same network as the attacker (192.168.76.212). For the local attacks, two docker containers are built, an inner and an outer container. The purpose of the inner container is to advertise a network (The one we are attacking) into the ospf process. The outer container will forward this into the larger network but will NOT install this newly advertised network/route into it's own routing table. The result of this is that return traffic is sent to the outer container and then forwarded onto the legimate host. Negating the routing update from the inner container allows us to forward the traffic onto the legitimate host, instead of the inner container.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_15.png)

Below the inner container can be seen redistributing a static route into the OSPF process.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_18.png)

Below the outer container makes use of route-maps to prevent the routing entry from being installed into its routing table.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_19.png)

For demonstration purposes, an SMB session is established to the SMB server on the same local network.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_16.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_17.png)

The only difference the `--redirect-local` flag would introduce, would again be a DNAT iptables rule, as mentioned above in the Redirect section.

**NB!** Remember to use the `--clean` flag when you are done with `--inject-local` or `--redirect-local` attacks.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_attack_20.png)