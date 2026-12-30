from p4py import drop, run, send


def receive(packet):
    match packet.ethernet.ethertype:
        case 0x0800:
            return send(1)
        case 0x86DD:
            return send(2)
        case _:
            return drop()


if __name__ == "__main__":
    run(receive)
