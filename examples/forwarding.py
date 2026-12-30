from p4py import run, send


def receive(packet):
    return send(1)


if __name__ == "__main__":
    run(receive)
