from p4py import MAC, Map, Port, drop, run, send


ports = Map[MAC, Port](capacity=4096)


def receive(packet):
    port = ports.get(packet.ethernet.dst)
    if port is None:
        return drop()
    return send(port)


if __name__ == "__main__":
    run(receive)
