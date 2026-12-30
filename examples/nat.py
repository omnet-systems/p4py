from ipaddress import IPv4Address

from p4py import Map, drop, run, send


translations = Map[IPv4Address, IPv4Address](capacity=1024)


def receive(packet):
    ip = packet.ipv4
    if ip is None or packet.tcp is None:
        return drop()
    translated = translations.get(ip.src)
    if translated is None:
        return drop()
    ip.src = translated
    return send(1)


if __name__ == "__main__":
    run(receive)
