### FHRP 

1. [Scan](#Scan)
2. [Attack](#Attack)

### Scan

The purpose of the scan module is to identify vulnerable HSRP/VRRP configurations.
To perform a scan, set your `--interface`, specify the `--scan` flag and specify the amount of packets you want to scan with `--count`. Set the `--protocol` flag with either hsrp, vrrp or both.

![](https://github.com/sensepost/routopsy/blob/master/docs/images/fhrp_scan.png)

### Attack

The attack module will sending higher priorty VRRP/HSRP packets which will result in the attacker machine becoming the default gateway for the network you are attacking.

#### HSRP

To perform an HSRP attack, set the `--interface`, `--attack`, `--target`, `--attack-count` and `--count` flags. Additionally, the protocol flag should be set to `--protocol hsrp`. The target you are setting could be identified in the scan phase as mentioned above. The `--attack-count` flag refers to how many HSRP hello packets will be sent. As soon as this number is reached, Routopsy will perform a cleanup to restore the host to its original state.

Below you can observe a victim performing a traceroute to 8.8.8.8 and before the attack is performed.

![](https://github.com/sensepost/routopsy/blob/master/docs/images/hsrp_attack_2.png)

The attack is performed.

![](https://github.com/sensepost/routopsy/blob/master/docs/images/hsrp_attack_1.png)

Observe now that the default gateway of the victim has changed.

![](https://github.com/sensepost/routopsy/blob/master/docs/images/hsrp_attack_3.png)

#### VRRP

To perform an VRRP attack, set the `--interface`, `--attack`, `--target` and `--count` flags. Additionally, the protocol flag should be set to `--protocol vrrp`. The target you are setting could be identified in the scan phase as mentioned above. 

Below you can observe a victim performing a traceroute to 8.8.8.8 and before the attack is performed.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/vrrp_attack_2.png)

The attack is performed.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/vrrp_attack_1.png)

Observe now that the default gateway of the victim has changed.

![](https://github.com/sensepost/routopsy/raw/master/docs/images/vrrp_attack_1.png)
