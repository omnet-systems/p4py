from ipaddress import IPv4Network

from p4py import drop, run, send


class Policy:
    def __init__(self):
        self.allowed = IPv4Network("192.0.2.0/24")

    def permits(self, ip):
        return ip.src in self.allowed


policy = Policy()


def receive(packet):
    ip = packet.ipv4
    if ip is not None and policy.permits(ip):
        return send(1)
    return drop()


if __name__ == "__main__":
    run(receive)
