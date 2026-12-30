from p4py import Counter, drop, run, send


traffic = Counter(size=2)


def receive(packet):
    if packet.ipv4 is None:
        traffic.count(0)
        return drop()
    traffic.count(1)
    return send(1)


if __name__ == "__main__":
    run(receive)
