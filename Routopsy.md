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

### DRP 

1. Scan
2. Attack
3. Inject/Redirect
4. Inject-Local/Redirect-Local

#### Scan

![](https://github.com/sensepost/routopsy/raw/master/drp_scan.png)

![](https://github.com/sensepost/routopsy/raw/master/drp_scan_2.png)

![Scanning for OSPF only](https://github.com/sensepost/routopsy/raw/master/drp_scan_2.png)