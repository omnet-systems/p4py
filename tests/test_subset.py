"""Ordinary Python control flow on a bounded compile-time input."""

import json

from support import ProgramTest, cli

from p4py import Error, Session, send

POLICY = """from enum import IntEnum
from p4py import run, drop, send

class Ether(IntEnum):
    IP = 0x0800
    V6 = 0x86dd

PORTS = {0: 1, 1: 2}
TYPES = (Ether.IP, Ether.V6)

def choose(frame):
    kind = frame.ethernet.ethertype
    match kind:
        case Ether.IP | Ether.V6:
            for i in range(2):
                if kind == TYPES[i]:
                    return send(PORTS[i])
            return drop()
        case _:
            return drop()

if __name__ == "__main__":
    run(choose)
"""


def kind_frame(kind):
    return bytes.fromhex("020000000001020000000002") + kind.to_bytes(2, "big") + bytes(46)


class SubsetTests(ProgramTest):
    def outputs(self, frames):
        proc = cli("simulate", self.path, stdin="".join(f.hex() + "\n" for f in frames))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return [json.loads(line)["port"] for line in proc.stdout.splitlines()]

    def test_enum_match_with_range_and_dict(self):
        self.source(POLICY)
        frames = [kind_frame(k) for k in (0x800, 0x86DD, 0x88B5)]
        self.assertEqual(self.outputs(frames), [1, 2, None])

    def test_sequence_continue_break_else_and_early_return(self):
        self.program("""
            k = frame.ethernet.ethertype
            for tag in (0x800, 0x806, 0x86dd):
                if tag == 0x806: continue
                if k == tag: break
            else:
                return drop()
            return send(2)
        """)
        frames = [kind_frame(k) for k in (0x800, 0x806, 0x86DD, 0x88B5)]
        self.assertEqual(self.outputs(frames), [2, None, 2, None])

    def test_membership_and_boolean_value_expressions(self):
        self.program("""
            k = frame.ethernet.ethertype
            valid = k in (1, 3, 7) and 0 < k < 8
            port = (k & 3) or 2
            if valid:
                return send(port)
            return drop()
        """)
        self.assertEqual(
            self.outputs([kind_frame(i) for i in range(9)]),
            [None, 1, None, 3, None, None, None, 3, None],
        )

    def test_mutable_constant_collection_is_watched(self):
        entries = {0: 1}

        def handle(frame):
            return send(entries[0])

        session = Session(handle)
        self.assertEqual(session.process(bytes(60)).port, 1)
        entries[0] = 2
        with self.assertRaises(Error):
            session.process(bytes(60))

    def test_bounded_range_and_expansion_rejections(self):
        for iterator, code in [
            ("range(1000000)", "E301"),
            ("range(frame.ingress)", "E101"),
            ("range(0, 2, 0)", "E101"),
            ("iter((0,1))", "E101"),
        ]:
            with self.subTest(iterator=iterator):
                self.program(f"for i in {iterator}:\n    pass\nreturn drop()")
                self.rejected(code)

    def test_unbounded_and_structural_patterns_are_rejected(self):
        for body in ("while True: pass", "match frame:\n    case [a, b]: return send(a)"):
            self.program(body)
            self.rejected("E101")

    def test_match_requires_coverage(self):
        self.program("match frame.ingress:\n    case 0: return send(2)")
        self.rejected("E002")
