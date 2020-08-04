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

![](https://github.com/sensepost/routopsy/raw/master/help.png)

### DRP 

1. [Scan](Scan)
2. Attack 
3. Inject/Redirect
4. Inject-Local/Redirect-Local

#### Scan
The purpose of the scan module is to identify potential vulnerabilities and to build 'config templates' which will be used to a configure an instance of a frrrouting docker container, should you chose to attack the protocol. Take note that the scan module will not build the container/perform any attacks, this is the vulnerability identification phase.

To perform a scan, set your `--interface`, specify the `--scan` flag and specify the amount of packets you want to scan with `--count`. 

![](https://github.com/sensepost/routopsy/raw/master/drp_scan.png)

A scan can be performed with/without the `--protocol` flag, and when negated all protocols are considered. If you would like to identify specific protocol/s you may specify one or many protocols.

![](https://github.com/sensepost/routopsy/raw/master/drp_scan_3.png)

![](https://github.com/sensepost/routopsy/raw/master/drp_scan_2.png)

As mentioned above the scan flag will build config templates and save them to `/tmp/config`, should the `--path` flag be negated. Feel free to inspect them :) The example below contains the necessary configuration required to join an identified OSPF process.

![](https://github.com/sensepost/routopsy/raw/master/drp_config_template_example_1.png)
