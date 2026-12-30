from p4py import drop, run, send


def receive(packet):
    if packet.arp is None:
        return drop()
    return send(2)


if __name__ == "__main__":
    run(receive)
