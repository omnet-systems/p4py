# Example contracts

These files exercise the proposed API. They are valid Python syntax and become executable as milestones land. Each row describes a separate program and acceptance fixture.

| Program | Positive case | Boundary or negative case |
| --- | --- | --- |
| [forwarding](forwarding.py) | Complete Ethernet frame leaves port 1 unchanged | 13 bytes drop |
| [ethernet_switch](ethernet_switch.py) | Install destination 02:00:00:00:00:01 → 2, observe port 2 | Empty map drops |
| [ipv4_router](ipv4_router.py) | Install /0 and 192.0.2.0/24 with distinct Route values. A matching TTL 2 packet takes /24, rewrites both MACs and exits with TTL 1 and a valid checksum | TTL 1 drops even with a route |
| [vlan](vlan.py) | Untagged frame gains tag 100 before original payload, exits port 2 | Already tagged drops |
| [firewall](firewall.py) | IPv4 from 192.0.2.8 exits port 1 | 192.0.3.8 and ARP drop |
| [ecmp](ecmp.py) | TCP source ports 1001 and 1002 select ports 1 and 2 respectively | UDP drops. Parity illustrates two equal paths, with no distribution guarantee |
| [nat](nat.py) | Map 192.0.2.4 to 198.51.100.4 on IPv4 TCP, verify IPv4 and TCP checksums | Missing entry drops. One-way static translation only |
| [telemetry](telemetry.py) | One ARP then two IPv4 frames leave counters [1,2] | Fresh session starts at [0,0] |
| [arp](arp.py) | A valid ARP request exits port 2 | IPv4 drops |
| [protocol_dispatch](protocol_dispatch.py) | Ethernet types 0x0800 and 0x86DD select ports 1 and 2 | Unknown discriminator drops. No IP fields are read |

Use unfragmented packets with fixed headers for baseline fixtures. The NAT example requires full TCP checksum support. Until then its expected compiler result is E301. A negative-only test cannot count toward ten working examples.
