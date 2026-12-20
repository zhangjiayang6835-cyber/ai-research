import os
import fcntl
import tempfile
from pathlib import Path


def atomic_write(data: bytes, destination: str) -> str:
    """Atomically write data to a file.

    Uses a temporary file in the same directory and atomic rename
    to prevent race conditions where readers see partial writes.

    Args:
        data: The bytes to write.
        destination: The target file path.

    Returns:
        Path to the saved file.
    """
    dest = Path(destination).resolve()
    dest.parent.mkdir(parents=True, exist_ok=True)

    temp_fd = None
    temp_path = None
    try:
        temp_fd, temp_path = tempfile.mkstemp(
            dir=dest.parent,
            prefix=f".atomic_write_{dest.name}_"
        )

        with os.fdopen(temp_fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())

        os.replace(temp_path, dest)
        return str(dest)
    except Exception:
        if temp_path and os.path.exists(temp_path):
            os.unlink(temp_path)
        raise


def fibonacci(n: int) -> int:
    """Compute the nth Fibonacci number with edge case handling.

    Uses iterative computation for O(n) time and O(1) space.
    Handles negative inputs by raising ValueError.
    Handles large inputs efficiently without recursion.

    Args:
        n: The index of the Fibonacci number to compute (non-negative).

    Returns:
        The nth Fibonacci number.

    Raises:
        ValueError: If n is negative.
        TypeError: If n is not an integer.
    """
    if not isinstance(n, int):
        raise TypeError("n must be an integer")
    if n < 0:
        raise ValueError("n must be non-negative")

    if n == 0:
        return 0
    if n == 1:
        return 1

    a, b = 0, 1
    for _ in range(2, n + 1):
        a, b = b, a + b
    return b
