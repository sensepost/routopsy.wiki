The purpose of the Playground is to provide users with a network which simulates the vulnerabilities that routopsy performs aatacks against.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen.png)

Two .yml files are provided which can be run with `docker-compose` which will deploy vulnerable DRP/FHRP configurations.

## Usage

### DRP 

1. git clone https://github.com/sensepost/routopsy.git
2. docker-compose -f routopsy/blob/master/playground/DRP/minilab.yml up

This will create a victim and a vulnerable container which Routopsy can attack. To demonstrate traffic interception and redirection two networks (172.28.0.0/16 and 172.29.0.0/16) are created. The VICTIM's default route points towards 172.28.0.1 and by performing routing attacks traffic can be redirected towards Routopsy (172.29.0.1)

Before an attack/inject/redirect is performed two networks can be observed. The routing table of the attacker also has zero knowledge of any other networks on any of the above mentioned intefaces.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_1.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_2.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_3.png)

After an attack is performed on the interface attached to the 172.29.0.0/16 network an additional network can be observed.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_4.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_5.png)

Feel free to play around with the `--inject` and `--redirect` flags within the playen. For further information regarding the operation of these flags refer to [DRP-Usage](https://github.com/sensepost/routopsy/wiki/DRP-Usage).

### FHRP 

1. git clone https://github.com/sensepost/routopsy.git
2. bash routopsy/blob/master/playground/FHRP/vulnerable_vrrp_network.sh up


