"""Árbol de Merkle y pruebas de inclusión.

Se usa un prefijo distinto para hojas (0x00) y nodos internos (0x01) para que
un nodo interno no pueda hacerse pasar por una hoja (ataque de segunda
preimagen).
"""
from .crypto_utils import sha256_hex

VACIO = sha256_hex(b"")


def hoja(hash_tx: str) -> str:
    return sha256_hex(b"\x00" + bytes.fromhex(hash_tx))


def _par(izq: str, der: str) -> str:
    return sha256_hex(b"\x01" + bytes.fromhex(izq) + bytes.fromhex(der))


def raiz(hashes_tx):
    if not hashes_tx:
        return VACIO
    nivel = [hoja(h) for h in hashes_tx]
    while len(nivel) > 1:
        if len(nivel) % 2:
            nivel.append(nivel[-1])  # si es impar se duplica el último
        nivel = [_par(nivel[i], nivel[i + 1]) for i in range(0, len(nivel), 2)]
    return nivel[0]


def prueba(hashes_tx, indice: int):
    """Lista de hermanos necesarios para subir de la hoja a la raíz."""
    if not 0 <= indice < len(hashes_tx):
        raise IndexError("Índice fuera de rango")
    nivel = [hoja(h) for h in hashes_tx]
    camino = []
    while len(nivel) > 1:
        if len(nivel) % 2:
            nivel.append(nivel[-1])
        hermano = indice ^ 1
        camino.append({"hash": nivel[hermano],
                       "lado": "izq" if hermano < indice else "der"})
        nivel = [_par(nivel[i], nivel[i + 1]) for i in range(0, len(nivel), 2)]
        indice //= 2
    return camino


def verificar_prueba(hash_tx: str, camino, raiz_esperada: str) -> bool:
    try:
        actual = hoja(hash_tx)
        for paso in camino:
            if paso["lado"] == "izq":
                actual = _par(paso["hash"], actual)
            elif paso["lado"] == "der":
                actual = _par(actual, paso["hash"])
            else:
                return False
        return actual == raiz_esperada
    except (KeyError, TypeError, ValueError):
        return False
