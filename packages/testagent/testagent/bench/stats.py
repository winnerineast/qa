"""Paired statistics using only the standard library (DESIGN.md section 51).

- ``mcnemar_exact_two_sided``: exact two-sided McNemar test on discordant pair counts.
- ``paired_bootstrap_ci``: percentile bootstrap interval on the mean paired difference.

Both are deterministic: the bootstrap draws only from ``random.Random(seed)``.
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence


def mcnemar_exact_two_sided(b: int, c: int) -> float:
    """Exact two-sided McNemar p-value for discordant counts ``b`` and ``c``.

    Under the null hypothesis each discordant pair is equally likely to fall in
    either direction, so the smaller count follows Binomial(b + c, 1/2). The
    two-sided p-value doubles the lower tail, capped at 1.
    """
    if b < 0 or c < 0:
        raise ValueError("discordant counts must be non-negative")
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1))
    return min(1.0, 2.0 * tail / (2.0**n))


def bootstrap_means(
    outcomes_a: Sequence[int | float],
    outcomes_b: Sequence[int | float],
    *,
    seed: int,
    resamples: int,
) -> list[float]:
    """Mean paired difference (b minus a) for each bootstrap resample, in draw order.

    Pairs are resampled together, so the pairing is preserved. The seed controls every draw.
    """
    if len(outcomes_a) != len(outcomes_b):
        raise ValueError("paired outcomes must have equal length")
    if not outcomes_a:
        raise ValueError("paired outcomes must not be empty")
    if resamples < 1:
        raise ValueError("resamples must be at least 1")

    diffs = [float(b) - float(a) for a, b in zip(outcomes_a, outcomes_b)]
    n = len(diffs)
    rng = random.Random(seed)
    return [sum(diffs[rng.randrange(n)] for _ in range(n)) / n for _ in range(resamples)]


def paired_bootstrap_ci(
    outcomes_a: Sequence[int | float],
    outcomes_b: Sequence[int | float],
    *,
    seed: int,
    resamples: int,
    level: float = 0.95,
) -> tuple[float, float]:
    """Percentile bootstrap interval on the mean paired difference ``b - a``.

    The interval collapses to the point value when every paired difference is equal.
    """
    if not 0 < level < 1:
        raise ValueError("level must lie strictly between 0 and 1")
    means = sorted(bootstrap_means(outcomes_a, outcomes_b, seed=seed, resamples=resamples))

    alpha = (1.0 - level) / 2.0
    low_index = int(alpha * (resamples - 1))
    high_index = int((1.0 - alpha) * (resamples - 1))
    return means[low_index], means[high_index]


def percentile(values: Sequence[float], q: float) -> float:
    """Linearly interpolated percentile for ``q`` in ``[0.0, 1.0]`` using stdlib only."""
    if not values:
        raise ValueError("percentile requires at least one value")
    if not 0.0 <= q <= 1.0:
        raise ValueError("percentile q must lie in [0.0, 1.0]")
    ordered = sorted(float(v) for v in values)
    if len(ordered) == 1:
        return ordered[0]
    pos = q * (len(ordered) - 1)
    lo = int(pos)
    hi = min(lo + 1, len(ordered) - 1)
    frac = pos - lo
    return ordered[lo] + frac * (ordered[hi] - ordered[lo])
