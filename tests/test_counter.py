"""Fixed-size packet counters: bounds, sequences, session copies and management reads."""

import tracemalloc
import unittest

from p4py.resources import Counter, activate
from p4py.values import Port


class Index(int):
    """An integer subclass that is not a Port."""


class CounterTests(unittest.TestCase):
    def test_construction(self):
        counter = Counter(size=2)
        self.assertEqual(counter.size, 2)
        self.assertEqual(counter.values(), (0, 0))
        with self.assertRaises(AttributeError):
            counter.size = 3
        for size in (True, 2.0, "2", None, Index(2)):
            with self.subTest(size=size), self.assertRaises(TypeError):
                Counter(size=size)
        for size in (0, -1):
            with self.subTest(size=size), self.assertRaises(ValueError):
                Counter(size=size)
        with self.assertRaises(TypeError):
            Counter()
        with self.assertRaises(TypeError):
            Counter(2)

    def test_sequence_increments_only_the_selected_counter(self):
        counter = Counter(size=3)
        for index in (0, 2, Port(2)):
            self.assertIsNone(counter.count(index))
        self.assertEqual(counter.values(), (1, 0, 2))
        self.assertEqual([counter.read(index) for index in (0, 1, Port(2))], [1, 0, 2])

    def test_invalid_indexes_change_nothing(self):
        counter = Counter(size=2)
        for method in (counter.count, counter.read):
            for index in (-1, 2, 1 << 80):
                with self.subTest(method=method.__name__, index=index):
                    with self.assertRaises(IndexError):
                        method(index)
            for index in (False, True, 1.0, "1", None, Index(1)):
                with self.subTest(method=method.__name__, index=index):
                    with self.assertRaises(TypeError):
                        method(index)
        self.assertEqual(counter.values(), (0, 0))

    def test_large_size_uses_sparse_storage(self):
        last = (1 << 60) - 1
        tracemalloc.start()
        try:
            counter = Counter(size=last + 1)
            counter.count(last)
            copy = counter.clone()
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 100_000)
        self.assertEqual(copy.read(last), 1)
        self.assertEqual(copy.read(0), 0)

    def test_clone_is_an_independent_snapshot(self):
        counter = Counter(size=2)
        counter.count(0)
        before = counter.values()
        copy = counter.clone()
        counter.count(0)
        copy.count(1)
        self.assertEqual(copy.size, 2)
        self.assertEqual(before, (1, 0))
        self.assertEqual(counter.values(), (2, 0))
        self.assertEqual(copy.values(), (1, 1))

    def test_activation_counts_on_the_session_copy(self):
        counter, other = Counter(size=2), Counter(size=2)
        first, second, other_copy = counter.clone(), counter.clone(), other.clone()
        for index in (0, 1, 1):
            with activate({counter: first, other: other_copy}):
                counter.count(index)
        with activate({counter: second}):
            counter.count(0)
        self.assertEqual(first.values(), (1, 2))
        self.assertEqual(second.values(), (1, 0))
        self.assertEqual(counter.values(), (0, 0))
        self.assertEqual(other_copy.values(), (0, 0))

    def test_active_bounds_and_clone(self):
        counter = Counter(size=2)
        session = counter.clone()
        with activate({counter: session}):
            counter.count(1)
            copy = counter.clone()
            with self.assertRaises(IndexError):
                counter.count(2)
        self.assertEqual(copy.values(), (0, 1))
        self.assertEqual(session.values(), (0, 1))

    def test_reads_are_rejected_while_packets_are_processed(self):
        counter = Counter(size=2)
        session = counter.clone()
        with activate({counter: session}):
            for target in (counter, session):
                with self.assertRaisesRegex(TypeError, "while packets are processed"):
                    target.read(0)
                with self.assertRaisesRegex(TypeError, "while packets are processed"):
                    target.values()
        self.assertEqual(session.read(0), 0)


if __name__ == "__main__":
    unittest.main()
