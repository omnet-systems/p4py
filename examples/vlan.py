from p4py import Ethernet, VLAN, drop, run, send


def receive(packet):
    if packet.vlan is not None:
        return drop()
    packet.insert_after(Ethernet, VLAN(vid=100))
    return send(2)


if __name__ == "__main__":
    run(receive)
