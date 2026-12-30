"""Explicit unsigned widths: identity, strict construction and widening arithmetic."""

import copy
import pickle
import unittest

from p4py import widths
from p4py.values import Port
from p4py.widths import is_unsigned_type, u1, u3, u8, u9, u16, u48, u128, unsigned_type


class WidthTests(unittest.TestCase):
    def test_every_width_is_exported_with_canonical_identity(self):
        names = [f"u{bits}" for bits in range(1, 129)]
        self.assertEqual(set(widths.__all__), {*names, "unsigned_type", "is_unsigned_type"})
        self.assertEqual(len(widths.__all__), len(set(widths.__all__)))
        for bits, name in enumerate(names, 1):
            with self.subTest(name=name):
                kind = getattr(widths, name)
                self.assertIs(unsigned_type(bits), kind)
                self.assertTrue(issubclass(kind, int))
                self.assertEqual(
                    (kind.__name__, kind.__module__, kind.bits), (name, "p4py.widths", bits)
                )

    def test_boundaries_of_every_width(self):
        for bits in range(1, 129):
            kind = unsigned_type(bits)
            with self.subTest(bits=bits):
                for value in (0, (1 << bits) - 1):
                    self.assertIs(type(kind(value)), kind)
                    self.assertEqual(kind(value), value)
                for value in (-1, 1 << bits):
                    with self.assertRaises(ValueError):
                        kind(value)

    def test_construction_rejects_everything_but_integers(self):
        for value in (True, False, 1.0, "1", b"1", None):
            with self.subTest(value=value), self.assertRaises(TypeError):
                u8(value)
        with self.assertRaises(TypeError):
            u8()
        with self.assertRaises(TypeError):
            u8("1", 10)

    def test_integer_subclasses_convert_when_in_range(self):
        for value in (u16(255), Port(255)):
            self.assertIs(type(u8(value)), u8)
        with self.assertRaises(ValueError):
            u8(u16(256))

    def test_arithmetic_widens_to_int(self):
        for value, expected in (
            (u8(255) + u8(1), 256),
            (u8(0) - 1, -1),
            (u8(255) * 2, 510),
            (u3(7) << 1, 14),
            (u9(511) & u8(15), 15),
        ):
            with self.subTest(expected=expected):
                self.assertIs(type(value), int)
                self.assertEqual(value, expected)

    def test_values_are_immutable(self):
        value = u8(1)
        for name in ("bits", "other"):
            with self.subTest(name=name), self.assertRaises(AttributeError):
                setattr(value, name, 9)
        self.assertEqual(value.bits, 8)

    def test_values_behave_as_integer_keys_and_bytes(self):
        self.assertEqual({u48(5): "found"}[5], "found")
        self.assertEqual(u16(0x0800).to_bytes(2, "big"), b"\x08\x00")
        self.assertEqual(str(u8(7)), "7")

    def test_copy_and_pickle_preserve_type(self):
        # Safe: only loads bytes pickled on the same line.
        for value in (u1(1), u128((1 << 128) - 1)):
            for result in (copy.deepcopy(value), pickle.loads(pickle.dumps(value))):
                self.assertIs(type(result), type(value))
                self.assertEqual(result, value)

    def test_invalid_widths(self):
        for width in (0, -1, 129):
            with self.subTest(width=width), self.assertRaises(ValueError):
                unsigned_type(width)
        for width in (True, 8.0, "8", None):
            with self.subTest(width=width), self.assertRaises(TypeError):
                unsigned_type(width)

    def test_type_predicate(self):
        class Derived(u8):
            pass

        self.assertTrue(is_unsigned_type(u1))
        self.assertTrue(is_unsigned_type(u128))
        for kind in (int, bool, Port, Derived, *u8.__bases__, u8(1), 8, "u8", None, []):
            with self.subTest(kind=kind):
                self.assertIs(is_unsigned_type(kind), False)


if __name__ == "__main__":
    unittest.main()
