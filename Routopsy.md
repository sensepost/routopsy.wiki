Lorem ipsum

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
5. [Inject-local](#Inject-local)
6. [Redirect-local](#Redirect-local)

#### Scan
The purpose of the scan module is to identify potential vulnerabilities and to build 'config templates' which will be used to a configure an instance of a frrrouting docker container, should you chose to attack the protocol. Take note that the scan module will not build the container/perform any attacks, this is the vulnerability identification phase.

To perform a scan, set your `--interface`, specify the `--scan` flag and specify the amount of packets you want to scan with `--count`. 

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_scan.png)

A scan can be performed with/without the `--protocol` flag, and when negated all protocols are considered. If you would like to identify specific protocol/s you may specify one or many protocols.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_scan_3.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_scan_2.png)

As mentioned above the scan flag will build config templates and save them to `/tmp/config`, should the `--path` flag be negated. Feel free to inspect them :) The example below contains the necessary configuration required to join an identified OSPF process.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/drp_config_template_example_1.png)

### Attack
The attack module will imply `--scan`, but will go one step further and mount the config templates into a frrouting docker container. The result of this is that Routopsy is able to establish a neighbor adjacency with an identified protocol and subsequently learns routing information which is automatically shared with the attackers host. This is achieved using docker host networking.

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

#### Inject

#### Redirect

#### Inject-local

#### Redirect-local