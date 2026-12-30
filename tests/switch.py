"""Isolated three-port simple_switch fixture. Every input needs a completion signal."""

import json
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

PORTS = range(3)
# Linux if_packet.h. A packet socket may deliver the outer VLAN in metadata.
SOL_PACKET, PACKET_AUXDATA = 263, 8
VLAN_VALID, TPID_VALID = 1 << 4, 1 << 6
AUX = struct.Struct("=IIIHHHH")


def receive(sock):
    data, controls, flags, address = sock.recvmsg(65536, socket.CMSG_SPACE(AUX.size))
    if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
        raise AssertionError("Truncated packet capture")
    for level, kind, info in controls:
        if (level, kind) == (SOL_PACKET, PACKET_AUXDATA):
            status, _, _, _, _, tci, tpid = AUX.unpack_from(info)
            if status & VLAN_VALID:
                if not status & TPID_VALID:
                    raise AssertionError("Missing TPID in VLAN capture")
                data = data[:12] + struct.pack("!HH", tpid, tci) + data[12:]
    return data, address


def setup_ports():
    def ip(*args):
        subprocess.run(["ip", "link", *args], check=True)

    ip("set", "lo", "up")
    for number in PORTS:
        host, device = f"host{number}", f"dev{number}"
        ip("add", host, "type", "veth", "peer", "name", device)
        for interface in [host, device]:
            ip("set", "dev", interface, "addrgenmode", "none")
            ip("set", "dev", interface, "up")


@contextmanager
def _start(pipeline: Path, work: Path, *, pcap=False):
    args = [
        "simple_switch",
        "--notifications-addr",
        f"ipc://{work}/notify",
        "--log-console",
        "-L",
        "debug",
    ]
    if pcap:
        args += ["--use-files", "0"]
    for i in PORTS:
        args.extend(["-i", f"{i}@dev{i}"])
    log = work / "switch.log"
    with log.open("wb") as output:
        proc = subprocess.Popen(
            [*args, str(pipeline / "program.json")],
            cwd=work,
            stdout=output,
            stderr=subprocess.STDOUT,
        )
        try:
            yield proc, log
        finally:
            proc.terminate()
            try:
                proc.wait(5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _wait(proc, log: Path, condition, timeout=5):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if proc.poll() is not None:
            break
        if condition(log.read_text()):
            return
        time.sleep(0.01)
    raise AssertionError(
        f"Switch failed to confirm operation (exit {proc.poll()})\n{log.read_text()[-3000:]}"
    )


@contextmanager
def preserve_failure(pipeline, trace):
    """Keep the inputs and tested build past cleanup of the isolated switch."""
    try:
        yield
    except AssertionError as exc:
        try:
            folder = Path(tempfile.mkdtemp(prefix="p4py-mismatch-"))
            (folder / "case.json").write_text(json.dumps(trace, indent=2) + "\n")
            shutil.copytree(pipeline, folder / "pipeline")
            exc.add_note(f"Packet comparison saved in {folder}")
        except OSError as error:
            exc.add_note(f"Could not retain packet comparison: {error}")
        raise


class Switch:
    def __init__(self, pipeline):
        self.pipeline = pipeline
        self.stack = ExitStack()
        self.frames = 0
        self.events = []

    def __enter__(self):
        try:
            work = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
            self.proc, self.log = self.stack.enter_context(_start(self.pipeline, work))
            _wait(self.proc, self.log, lambda text: "Thrift server was started" in text)
            self.command("show_tables")
            self.ports = []
            for i in PORTS:
                sock = self.stack.enter_context(
                    socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
                )
                sock.bind((f"host{i}", 0))
                sock.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
                self.ports.append(sock)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def command(self, command: str) -> str:
        self.events.append({"command": command})
        cli = subprocess.run(
            ["simple_switch_CLI", "--thrift-port", "9090"],
            input=command + "\n",
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        if "Done" not in cli.stdout or "Error" in cli.stdout or "Invalid" in cli.stdout:
            raise AssertionError(f"Control plane rejected {command}\n{cli.stdout}\n{cli.stderr}")
        return cli.stdout

    def counters(self, symbol: str, size: int) -> list[int]:
        commands = "\n".join(f"counter_read {symbol} {i}" for i in range(size))
        response = self.command(commands)
        counts = re.findall(rf"{symbol}\[(\d+)\]\s*=\s*\(\d+ bytes, (\d+) packets\)", response)
        if [int(i) for i, _ in counts] != list(range(size)):
            raise AssertionError(f"Missing counter result in {response}")
        return [int(value) for _, value in counts]

    def expect(self, data: bytes, port: int | None, output: bytes | None = None, *, ingress=0):
        self.events.append(
            {
                "input": data.hex(),
                "ingress": ingress,
                "port": port,
                "output": output.hex() if output is not None else None,
            }
        )
        with preserve_failure(self.pipeline, {"events": self.events}):
            self._expect(data, port, output, ingress)

    def _expect(self, data, port, output, ingress):
        """Count every copy on every port, then require a BMv2 log barrier for this frame."""
        sent = self.ports[ingress].send(data)
        if sent != len(data):
            raise AssertionError("Short injection")
        # Distinguish a wrong decision from a stalled switch. Consume a real
        # completion in either case so a mismatch cannot offset the next case.
        prefix = f"[{self.frames}.0] [cxt 0] "
        events = ("Dropping packet", "Transmitting packet")
        _wait(self.proc, self.log, lambda log: any(prefix + event in log for event in events))
        self.frames += 1
        completion = "Dropping packet" if port is None else "Transmitting packet"
        log = self.log.read_text()
        observed = [event for event in events if prefix + event in log]
        expected = [] if port is None else [(port, output)]
        actual = []
        deadline = time.monotonic() + (1 if "Transmitting packet" in observed else 0.05)
        while (remaining := deadline - time.monotonic()) > 0:
            for sock in select.select(self.ports, [], [], remaining)[0]:
                payload, address = receive(sock)
                if address[2] != socket.PACKET_OUTGOING:
                    actual.append((self.ports.index(sock), payload))
                    deadline = time.monotonic() + 0.05
        if observed != [completion] or expected != actual or self.proc.poll() is not None:
            raise AssertionError(
                f"{prefix}expected {completion}, observed {observed!r}\n"
                f"input {data.hex()}\nexpected {expected!r}\nobserved {actual!r}"
                f"\n{self.log.read_text()[-2000:]}"
            )


def _read_pcap(path: Path) -> list[bytes]:
    # BMv2 may leave the global header buffered on a port with zero output.
    contents = path.read_bytes()
    if not contents:
        return []
    if contents[:4] != bytes.fromhex("d4c3b2a1"):
        raise AssertionError("Invalid PCAP capture")
    cursor = 24
    frames = []
    while cursor < len(contents):
        _, _, size, wire = struct.unpack_from("<IIII", contents, cursor)
        cursor += 16
        if size != wire or cursor + size > len(contents):
            raise AssertionError("Truncated capture")
        frames.append(contents[cursor : cursor + size])
        cursor += size
    return frames


def check_pcap(pipeline, frames, expected, drops):
    trace = {
        "inputs": [f.hex() for f in frames],
        "drops": drops,
        "outputs": {port: [f.hex() for f in data] for port, data in expected.items()},
    }
    with preserve_failure(pipeline, trace):
        _check_pcap(pipeline, frames, expected, drops)


def _check_pcap(pipeline, frames, expected, drops):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for port in PORTS:
            with (work / f"dev{port}_in.pcap").open("wb") as stream:
                stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
                if port == 0:
                    for number, frame in enumerate(frames):
                        stream.write(struct.pack("<IIII", 1, number, len(frame), len(frame)))
                        stream.write(frame)
        with _start(pipeline, work, pcap=True) as (proc, log):
            _wait(
                proc,
                log,
                lambda s: (
                    s.count("Transmitting packet") + s.count("Dropping packet") == len(frames)
                ),
            )
            for i in drops:
                if f"[{i}.0] [cxt 0] Dropping packet" not in log.read_text():
                    raise AssertionError(f"Missing parser drop for packet {i}")
            _wait(
                proc,
                log,
                lambda _: all(
                    (work / f"dev{p}_out.pcap").exists()
                    and _read_pcap(work / f"dev{p}_out.pcap") == expected[p]
                    for p in PORTS
                ),
            )
