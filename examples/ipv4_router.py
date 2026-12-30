from dataclasses import dataclass
from ipaddress import IPv4Address

from p4py import MAC, Port, PrefixMap, drop, run, send


@dataclass
class Route:
    port: Port
    src: MAC
    next_hop: MAC

    def forward(self, packet):
        packet.ethernet.src = self.src
        packet.ethernet.dst = self.next_hop
        return send(self.port)


routes = PrefixMap[IPv4Address, Route](capacity=65536)


def receive(packet):
    ip = packet.ipv4
    if ip is None or ip.ttl <= 1:
        return drop()
    route = routes.get(ip.dst)
    if route is None:
        return drop()
    ip.ttl -= 1
    return route.forward(packet)


if __name__ == "__main__":
    run(receive)
