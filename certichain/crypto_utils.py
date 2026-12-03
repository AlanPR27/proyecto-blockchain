"""Funciones criptográficas del proyecto.

- Hash SHA-256 sobre una representación JSON canónica (mismo objeto -> mismos bytes).
- Firmas digitales Ed25519.
- Almacén de llaves (keystore): la llave privada se guarda cifrada con
  AES-256-GCM usando una clave derivada de la contraseña con scrypt.
  La llave privada nunca se escribe en texto plano.
"""
import base64
import hashlib
import json
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# Parámetros de scrypt. N=2^15 usa unos 32 MB de RAM por intento, lo que
# hace caro probar contraseñas por fuerza bruta.
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_N_MINIMO = 2 ** 14
LONGITUD_MINIMA_PASSWORD = 8


# ---------------------------------------------------------------- hashes
def canonical(obj) -> bytes:
    """Serializa un objeto a JSON de forma determinista."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hash_obj(obj) -> str:
    return sha256_hex(canonical(obj))


def hash_archivo(ruta) -> str:
    h = hashlib.sha256()
    with open(ruta, "rb") as f:
        for bloque in iter(lambda: f.read(65536), b""):
            h.update(bloque)
    return h.hexdigest()


def _b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


# ---------------------------------------------------------------- firmas
def generar_llave() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def privada_a_bytes(priv: Ed25519PrivateKey) -> bytes:
    return priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


def privada_desde_bytes(raw: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(raw)


def publica_hex(priv: Ed25519PrivateKey) -> str:
    return priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def firmar(priv: Ed25519PrivateKey, mensaje: bytes) -> str:
    return priv.sign(mensaje).hex()


def verificar_firma(publica: str, mensaje: bytes, firma: str) -> bool:
    try:
        llave = Ed25519PublicKey.from_public_bytes(bytes.fromhex(publica))
        llave.verify(bytes.fromhex(firma), mensaje)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---------------------------------------------------------------- keystore
def _derivar_clave(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(
        password.encode("utf-8"))


def cifrar_llave(priv: Ed25519PrivateKey, password: str, nombre: str = "") -> dict:
    """Devuelve un keystore (dict) con la llave privada cifrada."""
    if len(password) < LONGITUD_MINIMA_PASSWORD:
        raise ValueError("La contraseña debe tener al menos "
                         f"{LONGITUD_MINIMA_PASSWORD} caracteres")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    publica = publica_hex(priv)
    clave = _derivar_clave(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    # La llave pública va como dato asociado (AAD): si alguien la cambia en
    # el archivo, el descifrado falla.
    texto_cifrado = AESGCM(clave).encrypt(nonce, privada_a_bytes(priv),
                                          publica.encode("ascii"))
    return {
        "version": 1,
        "nombre": nombre,
        "publica": publica,
        "kdf": {"algoritmo": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R,
                "p": SCRYPT_P, "salt": _b64e(salt)},
        "cifrado": {"algoritmo": "AES-256-GCM", "nonce": _b64e(nonce),
                    "texto_cifrado": _b64e(texto_cifrado)},
    }


def descifrar_llave(keystore: dict, password: str) -> Ed25519PrivateKey:
    try:
        kdf = keystore["kdf"]
        cif = keystore["cifrado"]
        if kdf["algoritmo"] != "scrypt" or int(kdf["n"]) < SCRYPT_N_MINIMO:
            raise ValueError("Parámetros de derivación no permitidos")
        clave = _derivar_clave(password, _b64d(kdf["salt"]), int(kdf["n"]),
                               int(kdf["r"]), int(kdf["p"]))
        raw = AESGCM(clave).decrypt(_b64d(cif["nonce"]),
                                    _b64d(cif["texto_cifrado"]),
                                    keystore["publica"].encode("ascii"))
    except (InvalidTag, KeyError, TypeError, ValueError) as e:
        raise ValueError("Contraseña incorrecta o archivo de llave alterado") from e
    priv = privada_desde_bytes(raw)
    if publica_hex(priv) != keystore["publica"]:
        raise ValueError("La llave descifrada no coincide con la pública")
    return priv


def guardar_keystore(keystore: dict, ruta) -> None:
    with open(ruta, "w", encoding="utf-8") as f:
        json.dump(keystore, f, indent=2, ensure_ascii=False)
    try:
        os.chmod(ruta, 0o600)  # solo el dueño puede leerlo (Linux/macOS)
    except OSError:
        pass


def cargar_keystore(ruta) -> dict:
    with open(ruta, encoding="utf-8") as f:
        return json.load(f)
