# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Small deterministic generator. Python's `random` may change its output between versions; the decoy must
answer the same after an upgrade, so everything it invents comes from here."""
import hashlib

_M = (1 << 64) - 1


class Rng:
    def __init__(self, seed, *labels):
        h = hashlib.sha256(seed if isinstance(seed, bytes) else str(seed).encode())
        for x in labels:
            h.update(b"\x00" + str(x).encode())
        self._s = int.from_bytes(h.digest()[:8], "little")

    def next(self):                                             # SplitMix64
        self._s = (self._s + 0x9E3779B97F4A7C15) & _M
        z = self._s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M
        return z ^ (z >> 31)

    def below(self, n):
        return self.next() % n

    def between(self, a, b):
        """Integer in [a, b]."""
        return a + self.below(b - a + 1)

    def choice(self, seq):
        return seq[self.below(len(seq))]

    def chance(self, percent):
        return self.below(100) < percent

    def sample(self, seq, k):
        pool = list(seq)
        k = min(k, len(pool))
        for i in range(k):
            j = i + self.below(len(pool) - i)
            pool[i], pool[j] = pool[j], pool[i]
        return pool[:k]

    def bytes(self, n):
        out = b"".join(self.next().to_bytes(8, "little") for _ in range((n + 7) // 8))
        return out[:n]
