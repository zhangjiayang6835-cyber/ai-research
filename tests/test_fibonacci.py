"""Tests for fibonacci function."""

import pytest

from src.utils import fibonacci


class TestFibonacci:
    """Test the fibonacci function with edge cases."""

    def test_zero(self):
        assert fibonacci(0) == 0

    def test_one(self):
        assert fibonacci(1) == 1

    def test_two(self):
        assert fibonacci(2) == 1

    def test_three(self):
        assert fibonacci(3) == 2

    def test_ten(self):
        assert fibonacci(10) == 55

    def test_twenty(self):
        assert fibonacci(20) == 6765

    def test_negative_raises_value_error(self):
        with pytest.raises(ValueError):
            fibonacci(-1)

    def test_negative_large_raises_value_error(self):
        with pytest.raises(ValueError):
            fibonacci(-100)

    def test_float_raises_type_error(self):
        with pytest.raises(TypeError):
            fibonacci(1.5)

    def test_string_raises_type_error(self):
        with pytest.raises(TypeError):
            fibonacci("5")

    def test_none_raises_type_error(self):
        with pytest.raises(TypeError):
            fibonacci(None)

    def test_large_value(self):
        """Fibonacci of 100 should be computable without recursion issues."""
        result = fibonacci(100)
        assert result == 354224848179261915075

    def test_is_positive(self):
        """All Fibonacci numbers for n >= 0 should be positive (except fib(0)=0)."""
        for n in range(1, 50):
            assert fibonacci(n) > 0
