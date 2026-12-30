"""Reject conflicting table configuration before it can select different ports."""

import json
from ipaddress import IPv4Network

from router_vectors import ROUTES, ipv4_frame
from support import EXAMPLES, ProgramTest, cli, example
from test_release_contract import IPV6_TABLE

from p4py import Error, Session, build, table_commands

SWITCH = EXAMPLES / "ethernet_switch.py"
MAC = "aa:00:00:00:00:01"
FRAME = bytes.fromhex(MAC.replace(":", "")) + bytes(54)


class BatchTests(ProgramTest):
    def test_mixed_case_mac_cannot_change_port_on_the_way_to_the_compiler(self):
        # Sorting the keys before insertion used to reverse the chosen port.
        entries = self.root / "entries.json"
        for keys in ((MAC, MAC.upper()), (MAC.upper(), MAC)):
            entries.write_text(json.dumps({"ports": dict(zip(keys, [1, 2], strict=True))}))
            for command in [("simulate", SWITCH), ("build", SWITCH, "-o", self.out)]:
                with self.subTest(keys=keys, command=command[0]):
                    result = cli(*command, "--entries", entries, stdin=FRAME.hex() + "\n")
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertEqual(json.loads(result.stderr)["code"], "E102")
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(self.out.exists())

    def test_ambiguous_batch_is_atomic_and_later_calls_still_replace(self):
        session = Session(example("ethernet_switch").receive)
        session.install({"ports": {MAC: 0}})
        with self.assertRaises(Error) as error:
            session.install({"ports": {MAC: 1, MAC.upper(): 2}})
        self.assertEqual(error.exception.code, "E102")
        self.assertEqual(session.process(FRAME).port, 0)
        session.install({"ports": {MAC.upper(): 2}})
        self.assertEqual(session.process(FRAME).port, 2)
        self.assertEqual(len(session.resources["ports"]), 1)

    def test_equivalent_numeric_and_ipv6_keys(self):
        self.source(IPV6_TABLE)
        with self.assertRaises(Error) as error:
            build(self.path, self.out, entries={"peers": {"2001:db8::1": 1, "2001:0db8::1": 2}})
        self.assertEqual(error.exception.code, "E102")
        self.program(
            """
            port = by_input.get(frame.ingress)
            if port is None: return drop()
            return send(port)
            """,
            prelude="from p4py import Map, Port\nby_input = Map[Port, Port](capacity=2)",
        )
        for values in ({"1": 1, "01": 2}, {1: 1, "1": 2}):
            with self.subTest(values=values), self.assertRaises(Error) as error:
                build(self.path, self.out, entries={"by_input": values})
            self.assertEqual(error.exception.code, "E102")
        first = build(self.path, self.out, entries={"by_input": {1: 2, "0": 1}})
        commands = table_commands(self.out)
        second = build(self.path, self.out, entries={"by_input": {"0": 1, "1": 2}})
        self.assertEqual(first, second)
        self.assertEqual(table_commands(self.out), commands)

    def test_json_never_silently_discards_repeated_fields(self):
        file = self.root / "entries.json"
        for text in (
            '{"ports": {}, "ports": {}}',
            '{"ports": {"' + MAC + '": 2, "' + MAC + '": 1}}',
        ):
            file.write_text(text)
            for command in [("simulate", SWITCH), ("build", SWITCH, "-o", self.out)]:
                with self.subTest(text=text, command=command[0]):
                    result = cli(*command, "--entries", file, stdin=FRAME.hex() + "\n")
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(json.loads(result.stderr)["code"], "E502")
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(self.out.exists())

    def test_nonstandard_json_numbers_are_invalid_input(self):
        file = self.root / "entries.json"
        for invalid in ("NaN", "Infinity", "-Infinity"):
            file.write_text('{"ports": {"' + MAC + '": ' + invalid + "}}")
            for command in [("simulate", SWITCH), ("build", SWITCH, "-o", self.out)]:
                with self.subTest(invalid=invalid, command=command[0]):
                    result = cli(*command, "--entries", file, stdin=FRAME.hex() + "\n")
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(json.loads(result.stderr)["code"], "E502")
                    self.assertEqual(result.stdout, "")
                    self.assertFalse(self.out.exists())

    def test_native_prefix_and_equivalent_cidr_spelling(self):
        session = Session(example("ipv4_router").receive)
        prefix = "192.0.2.0/24"
        route = ROUTES["routes"][prefix]
        session.install({"routes": {IPv4Network(prefix): route}})
        self.assertEqual(session.process(ipv4_frame()).port, 2)
        with self.assertRaises(Error) as error:
            session.install({"routes": {prefix: route, "192.0.2.0/255.255.255.0": route}})
        self.assertEqual(error.exception.code, "E102")
        self.assertEqual(session.process(ipv4_frame()).port, 2)

    def test_repeated_fields_in_emitted_data_fail_before_commands(self):
        build(SWITCH, self.out, entries={"ports": {MAC: 2}})
        path = self.out / "entries.json"
        path.write_text(
            path.read_text().replace('"parameters":', '"parameters": [1], "parameters":')
        )
        with self.assertRaises(Error) as error:
            table_commands(self.out)
        self.assertEqual(error.exception.code, "E502")
