from p4py import drop, run, send


def receive(packet):
    tcp = packet.tcp
    if tcp is None:
        return drop()
    if tcp.src_port & 1:
        return send(1)
    return send(2)


if __name__ == "__main__":
    run(receive)
