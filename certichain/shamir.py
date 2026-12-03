"""Compartición de secretos de Shamir (esquema k de n).

El secreto es el término independiente de un polinomio aleatorio de grado k-1
sobre el campo finito Z_p, con p = 2^521 - 1 (primo de Mersenne):

    f(x) = s + a1*x + a2*x^2 + ... (mod p)

Cada parte es un punto (x, f(x)). Con k puntos se recupera f(0) = s por
interpolación de Lagrange; con menos de k no se obtiene información del secreto.
"""
import secrets

PRIMO = 2 ** 521 - 1


def _evaluar(coeficientes, x):
    """Evalúa el polinomio con el método de Horner (mod PRIMO)."""
    resultado = 0
    for c in reversed(coeficientes):
        resultado = (resultado * x + c) % PRIMO
    return resultado


def polinomio_y_partes(secreto: bytes, n: int, k: int):
    """Devuelve (coeficientes, partes). coeficientes[0] es el secreto."""
    if not 2 <= k <= n <= 255:
        raise ValueError("Se requiere 2 <= k <= n <= 255")
    s = int.from_bytes(secreto, "big")
    if s >= PRIMO:
        raise ValueError("El secreto es demasiado grande para el campo")
    coeficientes = [s] + [secrets.randbelow(PRIMO) for _ in range(k - 1)]
    return coeficientes, [(x, _evaluar(coeficientes, x)) for x in range(1, n + 1)]


def dividir(secreto: bytes, n: int, k: int):
    return polinomio_y_partes(secreto, n, k)[1]


def coeficientes_lagrange(xs):
    """L_i(0) para cada x_i: el peso con que cuenta cada parte."""
    pesos = []
    for i, xi in enumerate(xs):
        num, den = 1, 1
        for j, xj in enumerate(xs):
            if i != j:
                num = (num * -xj) % PRIMO
                den = (den * (xi - xj)) % PRIMO
        pesos.append(num * pow(den, -1, PRIMO) % PRIMO)
    return pesos


def interpolar_en_cero(partes) -> int:
    """f(0) por Lagrange. Con partes insuficientes da un número equivocado."""
    xs = [x for x, _ in partes]
    if len(partes) < 2 or len(set(xs)) != len(xs):
        raise ValueError("Se necesitan al menos 2 partes distintas")
    pesos = coeficientes_lagrange(xs)
    return sum(y * w for (_, y), w in zip(partes, pesos)) % PRIMO


def reconstruir(partes, longitud: int = 32) -> bytes:
    total = interpolar_en_cero(partes)
    if total >= 256 ** longitud:
        # Con partes insuficientes o de otro secreto el resultado es un
        # número aleatorio enorme que no cabe en 32 bytes.
        raise ValueError("Las partes no reconstruyen un secreto válido")
    return total.to_bytes(longitud, "big")


def parte_a_texto(parte) -> str:
    x, y = parte
    return f"{x}-{y:x}"


def texto_a_parte(texto: str):
    x, y = texto.strip().split("-", 1)
    return int(x), int(y, 16)
