"""Isolated three-port simple_switch fixture. Every input needs a completion signal."""
from contextlib import ExitStack, contextmanager
from pathlib import Path
import select
import socket
import struct
import subprocess
import tempfile
import time


PORTS = range(3)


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
    args = ["simple_switch", "--notifications-addr", f"ipc://{work}/notify",
            "--log-console", "-L", "debug"]
    if pcap:
        args += ["--use-files", "0"]
    for i in PORTS:
        args.extend(["-i", f"{i}@dev{i}"])
    log = work / "switch.log"
    with log.open("wb") as output:
        proc = subprocess.Popen([*args, str(pipeline / "program.json")], cwd=work,
                                stdout=output, stderr=subprocess.STDOUT)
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
    raise AssertionError(f"Switch failed to confirm operation (exit {proc.poll()})\n"
                         f"{log.read_text()[-3000:]}")


class Switch:
    def __init__(self, pipeline):
        self.pipeline = pipeline
        self.stack = ExitStack()
        self.frames = 0

    def __enter__(self):
        try:
            work = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
            self.proc, self.log = self.stack.enter_context(_start(self.pipeline, work))
            _wait(self.proc, self.log, lambda text: "Thrift server was started" in text)
            self.command("show_tables")
            self.ports = []
            for i in PORTS:
                sock = self.stack.enter_context(socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                                                              socket.htons(3)))
                sock.bind((f"host{i}", 0))
                self.ports.append(sock)
            return self
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self, *exc):
        self.stack.close()

    def command(self, command: str) -> str:
        cli = subprocess.run(["simple_switch_CLI", "--thrift-port", "9090"], input=command + "\n",
                             capture_output=True, text=True, timeout=10, check=True)
        if "Done" not in cli.stdout or "Error" in cli.stdout or "Invalid" in cli.stdout:
            raise AssertionError(f"Control plane rejected {command}\n{cli.stdout}\n{cli.stderr}")
        return cli.stdout

    def expect(self, data: bytes, port: int | None, output: bytes | None = None, *, ingress=0):
        """Count every copy on every port, then require a BMv2 log barrier for this frame."""
        sent = self.ports[ingress].send(data)
        if sent != len(data):
            raise AssertionError("Short injection")
        completion = "Dropping packet" if port is None else "Transmitting packet"
        token = f"[{self.frames}.0] [cxt 0] {completion}"
        _wait(self.proc, self.log, lambda log: token in log)
        self.frames += 1
        expected = [] if port is None else [(port, output)]
        actual = []
        deadline = time.monotonic() + (0.05 if not expected else 1)
        while (remaining := deadline - time.monotonic()) > 0:
            for sock in select.select(self.ports, [], [], remaining)[0]:
                payload, address = sock.recvfrom(65536)
                if address[2] != socket.PACKET_OUTGOING:
                    actual.append((self.ports.index(sock), payload))
                    deadline = time.monotonic() + 0.05
        if expected != actual or self.proc.poll() is not None:
            raise AssertionError(f"input {data.hex()}\nexpected {expected!r}\nobserved {actual!r}"
                                 f"\n{self.log.read_text()[-2000:]}")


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
        frames.append(contents[cursor:cursor + size])
        cursor += size
    return frames


def check_pcap(pipeline, frames, expected, drops):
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
            _wait(proc, log, lambda s: s.count("Transmitting packet") +
                  s.count("Dropping packet") == len(frames))
            for i in drops:
                if f"[{i}.0] [cxt 0] Dropping packet" not in log.read_text():
                    raise AssertionError(f"Missing parser drop for packet {i}")
            _wait(proc, log, lambda _: all((work / f"dev{p}_out.pcap").exists()
                                          and _read_pcap(work / f"dev{p}_out.pcap") == expected[p]
                                          for p in PORTS))
