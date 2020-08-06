The purpose of the playground is to provide users with a network which simulates the vulnerabilities that routopsy performs attacks against.

Two .yml files are provided which can be run with `docker-compose` which will deploy vulnerable DRP/FHRP configurations.

## Usage

### DRP

1. `git clone https://github.com/sensepost/routopsy.git`
2. `docker-compose -f routopsy/blob/master/playground/DRP/minilab.yml up`

This will create a victim and a vulnerable router which routopsy can attack. To demonstrate traffic interception and redirection two networks (172.28.0.0/16 and 172.29.0.0/16) are created. The VICTIM's default route points towards 172.28.0.1 and by performing routing attacks traffic can be redirected towards routopsy (172.29.0.1)

#### Network layout:  

![Playpen DRP](https://github.com/sensepost/routopsy/blob/master/docs/images/playpen_drp.png)

Before an attack/inject/redirect is performed two networks can be observed. The routing table of the attacker also has zero knowledge of any other networks on any of the above mentioned interfaces.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_1.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_2.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_3.png)

After an attack is performed on the interface attached to the 172.29.0.0/16 network an additional network can be observed.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_4.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_drp_5.png)

Feel free to play around with the `--inject` and `--redirect` flags within the playground. For further information regarding the operation of these flags refer to [DRP-Usage](https://github.com/sensepost/routopsy/wiki/DRP-Usage).

#### Cleaning Up

`docker-compose -f routopsy/blob/master/playground/DRP/minilab.yml down`

### FHRP 

1. `git clone https://github.com/sensepost/routopsy.git`
2. `bash routopsy/blob/master/playground/FHRP/vulnerable_vrrp_network.sh up`

This will create VRRP master and slave containers which have been configured with a virtual IP address of 172.13.37.254. Additionally, a VICTIM container is built with a default gateway configured as the aforementioned virtual IP address (172.13.37.254). Using routopsy, it is possible to perform a gateway takeover attack and redirect traffic towards the attacker and back towards the legitimate default gateway.

#### Network layout:  

![Playpen FHRP](https://github.com/sensepost/routopsy/blob/master/docs/images/playpen_fhrp.png)

A new interface will be added once the vulnerable_vrrp_network.sh is run.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_fhrp_1.png)

Perform a scan on the interfaces/network to confirm that you are able to identify the vulnerability. Observe the VICTIM's routing before performing an attack.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_fhrp_2.png)

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_fhrp_4.png)

Perform the attack.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_fhrp_3.png)

Observe the VICTIM's routing after the attack has been performed.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/playpen_fhrp_5.png)

#### Cleaning Up 

`bash routopsy/blob/master/playground/FHRP/vulnerable_vrrp_network.sh down`