"""Shamir sharing and Lagrange interpolation over Z_ORDER."""
from .group import ORDER, inv


def poly_eval(coeffs, x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = (acc * x + c) % ORDER
    return acc


def random_poly(constant: int, degree: int, rng) -> list:
    return [constant % ORDER] + [rng.randrange(ORDER) for _ in range(degree)]


def lagrange_at_zero(xs) -> list:
    """Coefficients lambda_i with f(0) = sum lambda_i f(x_i)."""
    lams = []
    for i, xi in enumerate(xs):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if i != j:
                num = num * (-xj) % ORDER
                den = den * (xi - xj) % ORDER
        lams.append(num * inv(den) % ORDER)
    return lams
