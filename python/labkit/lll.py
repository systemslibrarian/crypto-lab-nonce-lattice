"""Lattice reduction for this classroom game only: LLL with delta = 3/4.

This is the same method that the page uses. The rows stay exact whole numbers. Only the
Gram-Schmidt values, which decide the next step, are ordinary Python floats. The page also
uses floats, in the same order, so both give the same rows for the same basis.
"""

import math

DELTA = 0.75


def determinant(rows):
    """The exact determinant of a square matrix of whole numbers (Bareiss's method)."""
    matrix = [list(row) for row in rows]
    sign, previous = 1, 1
    for step in range(len(matrix) - 1):
        pivot = next((r for r in range(step, len(matrix)) if matrix[r][step]), None)
        if pivot is None:
            return 0
        if pivot != step:
            matrix[step], matrix[pivot] = matrix[pivot], matrix[step]
            sign = -sign
        top = matrix[step]
        for row in matrix[step + 1:]:
            for column in range(step + 1, len(matrix)):
                row[column] = (row[column] * top[step] - row[step] * top[column]) // previous
        previous = top[step]
    return sign * matrix[-1][-1]


def _nearest(value):
    """Round to the nearest whole number. A half goes up, as in the page's Math.round."""
    below = math.floor(value)
    return below + 1 if value - below >= 0.5 else below


def _dot(left, right):
    # A plain loop: sum() rounds differently in newer Python versions.
    total = 0.0
    for a, b in zip(left, right):
        total += a * b
    return total


def reduce_basis(rows, max_steps):
    """Return a reduced basis of the same lattice, or raise RuntimeError after max_steps steps."""
    basis = [list(row) for row in rows]
    star, norms = [], []  # Gram-Schmidt vectors of the rows before row k, and their squared lengths

    def gram_schmidt(row):
        """Split one row into its parts along the earlier vectors and the part that is left."""
        vector = [float(entry) for entry in row]
        rest, factors = vector, []
        for earlier, norm in zip(star, norms):
            factor = _dot(vector, earlier) / (norm or 1.0)
            factors.append(factor)
            rest = [a - factor * b for a, b in zip(rest, earlier)]
        return factors, rest, _dot(rest, rest)

    def keep(row):
        _, rest, norm = gram_schmidt(row)
        star.append(rest)
        norms.append(norm)

    keep(basis[0])
    k, steps = 1, 0
    while k < len(basis):
        steps += 1
        if steps > max_steps:
            raise RuntimeError(f"LLL did not finish within {max_steps} steps")
        factors, rest, norm = gram_schmidt(basis[k])
        for j in range(k - 1, -1, -1):  # Make row k shorter with the rows before it.
            if abs(factors[j]) > 0.5:
                times = _nearest(factors[j])
                basis[k] = [a - times * b for a, b in zip(basis[k], basis[j])]
                factors, rest, norm = gram_schmidt(basis[k])
        if norm >= (DELTA - factors[k - 1] * factors[k - 1]) * norms[k - 1]:
            star.append(rest)
            norms.append(norm)
            k += 1
            continue
        basis[k - 1], basis[k] = basis[k], basis[k - 1]  # Wrong order: swap and go back one row.
        star.pop()
        norms.pop()
        if k == 1:
            keep(basis[0])
        else:
            k -= 1
    return basis
