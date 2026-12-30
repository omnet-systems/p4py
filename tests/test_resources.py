import copy
import threading
import unittest

from p4py.resources import MAC, Map, activate
from p4py.values import Port

A = MAC("02:00:00:00:00:01")
B = MAC("02:00:00:00:00:02")
C = MAC("02:00:00:00:00:03")


class MACTests(unittest.TestCase):
    def test_conversions(self):
        mac = MAC("02:aB:00:00:00:Ff")
        self.assertEqual(str(mac), "02:ab:00:00:00:ff")
        self.assertEqual(int(mac), 0x02AB000000FF)
        self.assertEqual(bytes(mac), bytes.fromhex("02ab000000ff"))
        self.assertEqual(MAC.from_bytes(bytes(mac)), mac)
        self.assertEqual(repr(mac), "MAC('02:ab:00:00:00:ff')")

    def test_boundaries(self):
        self.assertEqual(int(MAC("00:00:00:00:00:00")), 0)
        self.assertEqual(int(MAC("ff:ff:ff:ff:ff:ff")), 2**48 - 1)

    def test_equality_and_hashing(self):
        same = MAC("02:00:00:00:00:01")
        self.assertEqual(A, same)
        self.assertEqual(hash(A), hash(same))
        self.assertNotEqual(A, B)
        self.assertNotIsInstance(A, int)
        for other in (int(A), str(A), bytes(A), None):
            with self.subTest(other=other):
                self.assertNotEqual(A, other)

    def test_immutable_and_copyable(self):
        with self.assertRaises(AttributeError):
            A.extra = 1
        self.assertEqual(copy.deepcopy(A), A)

    def test_malformed_text(self):
        for text in (
            "",
            "02:00:00:00:00",
            "02:00:00:00:00:01:02",
            "2:0:0:0:0:1",
            "02-00-00-00-00-01",
            "020000000001",
            "0g:00:00:00:00:01",
            " 02:00:00:00:00:01",
            "02:00:00:00:00:01\n",
            "\u06602:00:00:00:00:01",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                MAC(text)

    def test_wrong_types(self):
        for value in (None, True, 1, bytes(6), A):
            with self.subTest(value=value), self.assertRaises(TypeError):
                MAC(value)
        for value in (None, 6, "000000", bytearray(6), [0] * 6):
            with self.subTest(value=value), self.assertRaises(TypeError):
                MAC.from_bytes(value)
        for size in (0, 5, 7):
            with self.subTest(size=size), self.assertRaises(ValueError):
                MAC.from_bytes(bytes(size))


class MapTests(unittest.TestCase):
    def test_metadata_and_miss(self):
        table = Map[MAC, Port](capacity=4)
        self.assertIsInstance(table, Map)
        self.assertEqual((table.capacity, table.key_type, table.value_type), (4, MAC, Port))
        self.assertEqual(len(table), 0)
        self.assertIsNone(table.get(A))
        for name in ("capacity", "key_type", "value_type"):
            with self.subTest(name=name), self.assertRaises(AttributeError):
                setattr(table, name, None)

    def test_port_zero_is_a_hit(self):
        table = Map[MAC, Port](capacity=1)
        table[A] = 0
        self.assertEqual(table.get(A), 0)
        self.assertIsInstance(table.get(A), Port)

    def test_all_supported_type_pairs(self):
        samples = {MAC: A, Port: Port(7)}
        for key_type, key in samples.items():
            for value_type, value in samples.items():
                with self.subTest(key=key_type, value=value_type):
                    table = Map[key_type, value_type](capacity=1)
                    table[key] = value
                    self.assertEqual(table.get(key), value)

    def test_plain_integer_port_keys(self):
        table = Map[Port, MAC](capacity=1)
        table[3] = A
        self.assertEqual(table.get(3), A)
        self.assertEqual(table.get(Port(3)), A)
        self.assertIsInstance(list(table.items())[0][0], Port)

    def test_capacity_and_replacement(self):
        table = Map[MAC, Port](capacity=2)
        table[A] = 1
        table[B] = 2
        table[A] = 3
        with self.assertRaises(ValueError):
            table[C] = 4
        self.assertEqual(list(table.items()), [(A, 3), (B, 2)])
        self.assertEqual(len(table), 2)

    def test_items_is_a_snapshot(self):
        table = Map[MAC, Port](capacity=2)
        table[A] = 1
        before = table.items()
        table[B] = 2
        self.assertEqual(list(before), [(A, 1)])

    def test_clone_is_independent(self):
        table = Map[MAC, Port](capacity=2)
        table[A] = 1
        clone = table.clone()
        clone[A] = 2
        table[B] = 3
        self.assertEqual(list(table.items()), [(A, 1), (B, 3)])
        self.assertEqual(list(clone.items()), [(A, 2)])
        self.assertEqual((clone.capacity, clone.key_type, clone.value_type), (2, MAC, Port))

    def test_invalid_capacity(self):
        for value in (None, True, 1.0, "1"):
            with self.subTest(value=value), self.assertRaises(TypeError):
                Map[MAC, Port](capacity=value)
        for value in (0, -1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Map[MAC, Port](capacity=value)
        with self.assertRaises(TypeError):
            Map[MAC, Port]()
        with self.assertRaises(TypeError):
            Map[MAC, Port](4)

    def test_invalid_type_parameters(self):
        for parameters in (
            MAC,
            (MAC,),
            (MAC, Port, Port),
            (int, Port),
            (MAC, bool),
            (MAC, None),
            ([], Port),
        ):
            with self.subTest(parameters=parameters), self.assertRaises(TypeError):
                Map[parameters]
        with self.assertRaises(TypeError):
            Map(capacity=1)

    def test_invalid_macs_leave_the_map_unchanged(self):
        keys = Map[MAC, Port](capacity=1)
        values = Map[Port, MAC](capacity=1)
        for value in (None, True, 1, str(A), bytes(A), []):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    keys.get(value)
                with self.assertRaises(TypeError):
                    keys[value] = 1
                with self.assertRaises(TypeError):
                    values[1] = value
        self.assertEqual((len(keys), len(values)), (0, 0))

    def test_invalid_ports_leave_the_map_unchanged(self):
        keys = Map[Port, MAC](capacity=1)
        values = Map[MAC, Port](capacity=1)
        values[A] = 5
        for port, error in (
            (None, TypeError),
            (False, TypeError),
            (1.0, TypeError),
            ("1", TypeError),
            (-1, ValueError),
            (511, ValueError),
        ):
            with self.subTest(port=port):
                with self.assertRaises(error):
                    keys.get(port)
                with self.assertRaises(error):
                    keys[port] = A
                with self.assertRaises(error):
                    values[A] = port
        self.assertEqual(len(keys), 0)
        self.assertEqual(values.get(A), 5)


class ActivationTests(unittest.TestCase):
    def setUp(self):
        self.table = Map[MAC, Port](capacity=2)
        self.table[A] = 1
        self.clone = self.table.clone()
        self.clone[A] = 2
        self.clone[B] = 3

    def test_original_reads_the_clone(self):
        with activate({self.table: self.clone}):
            self.assertEqual(self.table.get(A), 2)
            self.assertEqual(len(self.table), 2)
            self.assertEqual(list(self.table.items()), [(A, 2), (B, 3)])
            self.assertEqual(self.table.clone().get(B), 3)
            self.assertEqual(self.clone.get(A), 2)
        self.assertEqual(self.table.get(A), 1)
        self.assertEqual(len(self.table), 1)

    def test_assignment_is_rejected_for_every_map(self):
        other = Map[MAC, Port](capacity=1)
        for copies in ({self.table: self.clone}, {}):
            with activate(copies):
                for table in (self.table, self.clone, other):
                    with self.assertRaises(TypeError):
                        table[A] = 9
        self.table[A] = 4
        self.assertEqual(self.table.get(A), 4)
        self.assertEqual(self.clone.get(A), 2)
        self.assertEqual(len(other), 0)

    def test_restores_after_an_exception(self):
        with self.assertRaises(RuntimeError), activate({self.table: self.clone}):
            raise RuntimeError
        self.table[B] = 5
        self.assertEqual(self.table.get(B), 5)

    def test_nested_activation_restores_the_outer_one(self):
        inner = self.table.clone()
        with activate({self.table: self.clone}):
            with activate({self.table: inner}):
                self.assertEqual(self.table.get(A), 1)
            self.assertEqual(self.table.get(A), 2)

    def test_later_changes_to_copies_are_ignored(self):
        copies = {self.table: self.clone}
        with activate(copies):
            copies.clear()
            self.assertEqual(self.table.get(A), 2)

    def test_other_threads_are_unaffected(self):
        seen = []
        with activate({self.table: self.clone}):
            worker = threading.Thread(target=lambda: seen.append(self.table.get(A)))
            worker.start()
            worker.join()
        self.assertEqual(seen, [1])


if __name__ == "__main__":
    unittest.main()
