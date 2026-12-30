"""Address scalars, dataclass records and longest-prefix lookup."""

import unittest
from dataclasses import InitVar, dataclass, field
from enum import IntEnum
from ipaddress import IPv4Address, IPv4Network, IPv6Address
from typing import Annotated, ClassVar, Optional

from p4py.resources import MAC, Map, PrefixMap, activate, record_fields
from p4py.values import Port

A = MAC("02:00:00:00:00:01")
B = MAC("02:00:00:00:00:02")
V4 = IPv4Address("10.1.2.3")
V6 = IPv6Address("2001:db8::1")


@dataclass
class Route:
    port: Port
    src: MAC
    next_hop: MAC

    def swap(self):
        self.src, self.next_hop = self.next_hop, self.src
        return self.port


@dataclass(frozen=True, slots=True)
class Tunnel:
    remote: IPv6Address
    local: IPv4Address
    port: "Port" = 0


def network(text):
    return IPv4Network(text)


class AddressTests(unittest.TestCase):
    def test_exact_keys_and_values(self):
        for kind, value in ((IPv4Address, V4), (IPv6Address, V6)):
            with self.subTest(kind=kind):
                table = Map[kind, kind](capacity=1)
                table[value] = value
                self.assertEqual(table.get(kind(str(value))), value)
                self.assertEqual(table.items(), ((value, value),))
                self.assertIsNone(table.get(kind(0)))

    def test_no_coercion(self):
        class Address(IPv4Address):
            pass

        for kind, bad in (
            (IPv4Address, (V6, "10.1.2.3", 1, None, Address(1), network("10.0.0.0/8"))),
            (IPv6Address, (V4, "::1", 1, None)),
        ):
            table = Map[kind, kind](capacity=1)
            for value in bad:
                with self.subTest(kind=kind, value=value):
                    with self.assertRaises(TypeError):
                        table.get(value)
                    with self.assertRaises(TypeError):
                        table[value] = kind(1)
                    with self.assertRaises(TypeError):
                        table[kind(1)] = value
            self.assertEqual(len(table), 0)

    def test_scoped_ipv6_has_no_wire_encoding(self):
        table = Map[IPv6Address, Port](capacity=1)
        with self.assertRaises(ValueError):
            table[IPv6Address("fe80::1%eth0")] = 1

    def test_integer_subclass_ports_become_plain_ports(self):
        class Named(IntEnum):
            UPLINK = 4

        class Loud(int):
            def _fail(self, *args):
                raise AssertionError("user code ran")

            __int__ = __index__ = __le__ = __ge__ = __gt__ = __lt__ = _fail

        table = Map[MAC, Port](capacity=1)
        for value in (Named.UPLINK, Loud(4)):
            table[A] = value
            self.assertIs(type(table.get(A)), Port)
            self.assertEqual(table.get(A), 4)


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.table = Map[MAC, Route](capacity=2)

    def test_fields(self):
        self.assertEqual(record_fields(Route), (("port", Port), ("src", MAC), ("next_hop", MAC)))
        self.assertEqual(
            record_fields(Tunnel), (("remote", IPv6Address), ("local", IPv4Address), ("port", Port))
        )
        for kind in (MAC, Port, IPv4Address, IPv6Address):
            self.assertEqual(record_fields(kind), ())

    def test_write_takes_a_typed_snapshot(self):
        route = Route(0, A, B)
        self.table[A] = route
        route.port = 9
        stored = self.table.get(A)
        self.assertEqual(stored, Route(0, A, B))
        self.assertIs(type(stored), Route)
        self.assertIs(type(stored.port), Port)

    def test_reads_are_independent_copies(self):
        self.table[A] = Route(1, A, B)
        clone = self.table.clone()
        for table in (self.table, clone):
            self.assertEqual(table.get(A).swap(), 1)
            table.items()[0][1].swap()
            table.get(A).port = 8
        for table in (self.table, clone):
            self.assertEqual(table.get(A), Route(1, A, B))
        clone[A] = Route(2, B, A)
        self.assertEqual(self.table.get(A).port, 1)

    def test_frozen_slotted_record(self):
        table = Map[Port, Tunnel](capacity=1)
        table[1] = Tunnel(V6, V4)
        self.assertEqual(table.get(1), Tunnel(V6, V4, 0))
        self.assertIsNot(table.get(1), table.get(1))
        self.assertIs(type(table.get(1).port), Port)

    def test_invalid_values_leave_the_map_unchanged(self):
        class Child(Route):
            pass

        incomplete = Route(1, A, B)
        del incomplete.src
        self.table[A] = Route(1, A, B)
        for value, error in (
            (Route(511, A, B), ValueError),
            (Route(True, A, B), TypeError),
            (Route(1, str(A), B), TypeError),
            (Route(1, A, None), TypeError),
            (Child(1, A, B), TypeError),
            (incomplete, TypeError),
            (None, TypeError),
            ((1, A, B), TypeError),
            (Route, TypeError),
        ):
            with self.assertRaises(error):
                self.table[A] = value
        self.assertEqual(self.table.items(), ((A, Route(1, A, B)),))

    def test_error_names_the_field(self):
        with self.assertRaisesRegex(ValueError, r"Route\.port"):
            self.table[A] = Route(511, A, B)

    def test_snapshots_run_no_user_code(self):
        calls = []

        @dataclass
        class Loud:
            port: Port
            seed: InitVar[int] = 0
            unit: ClassVar[int] = 1

            def __new__(cls, *args):
                calls.append("new")
                return super().__new__(cls)

            def __post_init__(self, seed):
                calls.append("init")

            def __getattribute__(self, name):
                calls.append(name)
                return super().__getattribute__(name)

            def __setattr__(self, name, value):
                calls.append(name)
                super().__setattr__(name, value)

            def __copy__(self):
                calls.append("copy")

            __deepcopy__ = __reduce__ = __copy__

        value = Loud(3)
        calls.clear()
        table = Map[MAC, Loud](capacity=1)
        table[A] = value
        copies = [table.get(A), table.items()[0][1], table.clone().get(A)]
        self.assertEqual(calls, [])
        self.assertEqual([copy.port for copy in copies], [3, 3, 3])

    def test_unsupported_records(self):
        @dataclass
        class Empty:
            pass

        @dataclass
        class Nested:
            route: Route

        @dataclass
        class Unresolved:
            port: "Missing"  # noqa: F821

        @dataclass
        class Descriptor:
            port: Port = property(lambda self: 1)

        @dataclass
        class Builtin(dict):
            port: Port = 0

        @dataclass
        class Finalized:
            port: Port

            def __del__(self):
                pass

        class Undecorated(Route):
            extra: Port

        class Plain:
            port: Port

        def with_type(annotation):
            @dataclass
            class Record:
                port: annotation = field(default=None)

            return Record

        kinds = [Empty, Nested, Unresolved, Descriptor, Builtin, Finalized, Undecorated, Plain]
        kinds += [
            with_type(t)
            for t in (
                int,
                bool,
                str,
                bytes,
                object,
                IPv4Network,
                list[Port],
                Optional[Port],
                Annotated[Port, 1],
                None,
            )
        ]
        for kind in [*kinds, int, None, Route(1, A, B)]:
            with self.subTest(kind=kind):
                with self.assertRaises(TypeError):
                    record_fields(kind)
                with self.assertRaises(TypeError):
                    Map[MAC, kind]

    def test_records_are_not_keys(self):
        for kind in (Route, Tunnel):
            with self.assertRaises(TypeError):
                Map[kind, Port]

    def test_schema_survives_removal_of_the_defining_module(self):
        """The compiler inspects records after runpy has removed the source module."""
        import sys
        import types

        module = types.ModuleType("p4py_test_records")
        sys.modules[module.__name__] = module
        try:
            exec(
                "from __future__ import annotations\n"
                "from dataclasses import dataclass\n"
                "from p4py.values import Port\n"
                "from p4py.resources import MAC, Map\n"
                "@dataclass\nclass Late:\n    port: Port\n"
                "table = Map[MAC, Late](capacity=1)\n",
                module.__dict__,
            )
        finally:
            del sys.modules[module.__name__]
        self.assertEqual(record_fields(module.Late), (("port", Port),))
        module.table[A] = module.Late(2)
        self.assertEqual(module.table.get(A).port, 2)


class PrefixMapTests(unittest.TestCase):
    def setUp(self):
        self.table = PrefixMap[IPv4Address, Port](capacity=5)

    def test_metadata(self):
        self.assertIsInstance(self.table, Map)
        self.assertIsInstance(self.table, PrefixMap)
        self.assertEqual(
            (self.table.capacity, self.table.key_type, self.table.value_type),
            (5, IPv4Address, Port),
        )
        self.assertIsNone(self.table.get(V4))

    def test_longest_match_in_any_insertion_order(self):
        prefixes = ["0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/32"]
        expected = {
            "10.1.2.3": 4,
            "10.1.2.4": 3,
            "10.1.3.0": 2,
            "10.2.0.0": 1,
            "11.0.0.0": 0,
            "9.255.255.255": 0,
            "0.0.0.0": 0,
            "255.255.255.255": 0,
        }
        for order in (range(5), reversed(range(5)), (2, 4, 0, 3, 1)):
            table = self.table.clone()
            for index in order:
                table[network(prefixes[index])] = index
            for address, port in expected.items():
                with self.subTest(address=address):
                    self.assertEqual(table.get(IPv4Address(address)), port)

    def test_every_prefix_length_boundary(self):
        for length in range(33):
            table = PrefixMap[IPv4Address, Port](capacity=1)
            prefix = IPv4Network((int(V4), length), strict=False)
            table[prefix] = 0
            first, last = int(prefix.network_address), int(prefix.broadcast_address)
            for number in (first, last):
                self.assertEqual(table.get(IPv4Address(number)), 0)
            for number in (first - 1, last + 1):
                if 0 <= number < 2**32:
                    self.assertIsNone(table.get(IPv4Address(number)))

    def test_capacity_counts_distinct_prefixes(self):
        table = PrefixMap[IPv4Address, Port](capacity=2)
        table[network("10.0.0.0/8")] = 1
        table[network("10.0.0.0/16")] = 2
        table[network("10.0.0.0/255.0.0.0")] = 3
        with self.assertRaises(ValueError):
            table[network("10.0.0.0/24")] = 4
        self.assertEqual(len(table), 2)
        self.assertEqual(table.items(), ((network("10.0.0.0/8"), 3), (network("10.0.0.0/16"), 2)))

    def test_key_types(self):
        for key in (V4, "10.0.0.0/8", 0, None, (0, 0)):
            with self.subTest(key=key), self.assertRaises(TypeError):
                self.table[key] = 1
        for key in (network("10.0.0.0/8"), V6, "10.0.0.1", 0, None):
            with self.subTest(key=key), self.assertRaises(TypeError):
                self.table.get(key)
        with self.assertRaises(ValueError):
            self.table[network("10.0.0.0/8")] = 511
        self.assertEqual(len(self.table), 0)

    def test_type_parameters(self):
        for parameters in (
            IPv4Address,
            (IPv4Network, Port),
            (IPv6Address, Port),
            (MAC, Port),
            (Port, Port),
            (IPv4Address, int),
            (IPv4Address, Port, Port),
        ):
            with self.subTest(parameters=parameters), self.assertRaises(TypeError):
                PrefixMap[parameters]
        with self.assertRaises(TypeError):
            PrefixMap(capacity=1)
        with self.assertRaises(ValueError):
            PrefixMap[IPv4Address, Port](capacity=0)

    def test_record_values_are_copied(self):
        table = PrefixMap[IPv4Address, Route](capacity=1)
        table[network("0.0.0.0/0")] = Route(2, A, B)
        table.get(V4).swap()
        table.items()[0][1].swap()
        self.assertEqual(table.get(V4), Route(2, A, B))

    def test_clone_alias_and_session(self):
        alias = self.table
        self.table[network("10.0.0.0/8")] = 1
        clone = self.table.clone()
        self.assertIs(type(clone), PrefixMap)
        clone[network("10.1.0.0/16")] = 2
        with activate({self.table: clone}):
            self.assertEqual(alias.get(V4), 2)
            self.assertEqual(len(alias), 2)
            self.assertEqual(alias.items(), clone.items())
            self.assertEqual(alias.clone().get(V4), 2)
            for table in (alias, clone):
                with self.assertRaises(TypeError):
                    table[network("0.0.0.0/0")] = 3
        self.assertEqual(alias.get(V4), 1)
        self.assertEqual(alias.items(), ((network("10.0.0.0/8"), 1),))


if __name__ == "__main__":
    unittest.main()
