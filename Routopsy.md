## Prerequisites

1. [docker](https://www.docker.com/get-started)
2. [python3](https://www.python.org/downloads/)
3. [pip](https://pip.pypa.io/en/stable/installing/)
4. [virtualenv](https://virtualenv.pypa.io/en/latest/installation.html) - optional

## Installation and Setup

We recommend that you install routopsy within a [virtual environment](https://realpython.com/python-virtual-environments-a-primer/) so that any currently installed packages don't clash with the packages routopsy makes use of.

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

For Dynamic Routing Protocol (DRP) related usage head over to:

[DRP specific usage](https://github.com/sensepost/routopsy/wiki/DRP-Usage)

For First-Hop Redundancy Protocol (FHRP) related usage head over to:

[FHRP specific usage](https://github.com/sensepost/routopsy/wiki/FHRP-Usage)