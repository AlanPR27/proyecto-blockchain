"""Núcleo de la cadena: transacciones, bloques, validación y consenso.

Tipos de transacción:
  EMISION     registra el hash de una constancia (requiere multifirma k de n)
  REVOCACION  invalida una constancia emitida antes (también multifirma)

Consenso: prueba de trabajo (PoW). Ante dos cadenas válidas distintas gana la
que acumula más trabajo; si empatan, cada nodo conserva la suya.
"""
import copy
import re
import time

from . import merkle
from .crypto_utils import canonical, firmar, hash_obj, publica_hex, verificar_firma

TIPOS = ("EMISION", "REVOCACION")
CAMPOS_ENCABEZADO = ("indice", "timestamp", "hash_anterior", "raiz_merkle",
                     "dificultad", "nonce", "minero")
MAX_SEGUNDOS_FUTURO = 120
MAX_TX_POR_BLOQUE = 100
HEX64 = re.compile(r"^[0-9a-f]{64}$")


class ErrorValidacion(Exception):
    """Dato que no cumple las reglas de la red."""


def ahora_ms() -> int:
    return int(time.time() * 1000)


# ------------------------------------------------------------ transacciones
def cuerpo_firmable(tx: dict) -> dict:
    return {k: v for k, v in tx.items() if k not in ("firmas", "txid")}


def calcular_txid(tx: dict) -> str:
    return hash_obj(cuerpo_firmable(tx))


def hash_tx_completa(tx: dict) -> str:
    """Hash de la transacción con firmas; es lo que entra al árbol de Merkle."""
    return hash_obj(tx)


def crear_transaccion(tipo: str, emisor: str, datos: dict) -> dict:
    tx = {"tipo": tipo, "emisor": emisor, "datos": datos,
          "timestamp": ahora_ms()}
    tx["txid"] = calcular_txid(tx)
    tx["firmas"] = []
    return tx


def firmar_transaccion(tx: dict, priv) -> dict:
    """Agrega (o reemplaza) la firma de una autoridad."""
    mensaje = canonical(cuerpo_firmable(tx))
    pub = publica_hex(priv)
    tx["firmas"] = [f for f in tx["firmas"] if f.get("publica") != pub]
    tx["firmas"].append({"publica": pub, "firma": firmar(priv, mensaje)})
    return tx


# ------------------------------------------------------------ bloques
def encabezado(bloque: dict) -> dict:
    return {k: bloque[k] for k in CAMPOS_ENCABEZADO}


def hash_bloque(bloque: dict) -> str:
    return hash_obj(encabezado(bloque))


def cumple_pow(hash_hex: str, dificultad: int) -> bool:
    return hash_hex.startswith("0" * dificultad)


def normalizar_bloque(b: dict) -> dict:
    """Se queda solo con los campos conocidos (descarta basura extra)."""
    try:
        bloque = {k: b[k] for k in CAMPOS_ENCABEZADO}
        bloque["transacciones"] = list(b["transacciones"])
    except (KeyError, TypeError) as e:
        raise ErrorValidacion(f"Bloque mal formado: {e}") from e
    return bloque


def bloque_publico(b: dict) -> dict:
    """Bloque con su hash, para mostrarlo en la API."""
    salida = copy.deepcopy(b)
    salida["hash"] = hash_bloque(b)
    return salida


def trabajo(cadena) -> int:
    return sum(16 ** b["dificultad"] for b in cadena[1:])


class Blockchain:
    def __init__(self, config: dict):
        self.config = config
        self.dificultad = int(config["dificultad"])
        self.emisores = config["emisores"]
        self.genesis = self._crear_genesis()
        self.cadena = [self.genesis]
        self.estado = {}            # doc_hash -> información de la constancia
        self.confirmadas = set()    # txid ya incluidos en la cadena
        self.pendientes = {}        # txid -> tx (mempool)

    def _crear_genesis(self) -> dict:
        # El génesis se deriva de la configuración de la red; si dos nodos
        # tienen configuración distinta, sus cadenas son incompatibles.
        return {"indice": 0, "timestamp": int(self.config["genesis_timestamp"]),
                "hash_anterior": "0" * 64, "raiz_merkle": hash_obj(self.config),
                "dificultad": 0, "nonce": 0, "minero": "genesis",
                "transacciones": []}

    @property
    def ultimo(self) -> dict:
        return self.cadena[-1]

    # -------------------------------------------------- validación de tx
    def validar_transaccion(self, tx: dict, estado: dict) -> None:
        if not isinstance(tx, dict):
            raise ErrorValidacion("La transacción debe ser un objeto")
        for campo in ("tipo", "emisor", "datos", "timestamp", "txid", "firmas"):
            if campo not in tx:
                raise ErrorValidacion(f"Falta el campo '{campo}'")
        if tx["tipo"] not in TIPOS:
            raise ErrorValidacion(f"Tipo desconocido: {tx['tipo']}")
        if tx["txid"] != calcular_txid(tx):
            raise ErrorValidacion("El txid no corresponde al contenido (datos alterados)")
        if not isinstance(tx["timestamp"], int) or \
                tx["timestamp"] > ahora_ms() + MAX_SEGUNDOS_FUTURO * 1000:
            raise ErrorValidacion("Marca de tiempo inválida")

        emisor = self.emisores.get(tx["emisor"])
        if emisor is None:
            raise ErrorValidacion(f"Emisor no registrado: {tx['emisor']}")
        self._validar_multifirma(tx, emisor)

        datos = tx["datos"]
        if not isinstance(datos, dict):
            raise ErrorValidacion("'datos' debe ser un objeto")
        doc = datos.get("doc_hash")
        if not isinstance(doc, str) or not HEX64.match(doc):
            raise ErrorValidacion("doc_hash debe ser un SHA-256 en hexadecimal")

        if tx["tipo"] == "EMISION":
            for campo in ("alumno", "matricula", "programa", "concepto"):
                if not isinstance(datos.get(campo), str) or not datos[campo].strip():
                    raise ErrorValidacion(f"Falta el dato '{campo}'")
            if doc in estado:
                raise ErrorValidacion("Esa constancia ya fue registrada")
        else:  # REVOCACION
            registro = estado.get(doc)
            if registro is None:
                raise ErrorValidacion("No existe una constancia con ese hash")
            if registro["emisor"] != tx["emisor"]:
                raise ErrorValidacion("Solo el emisor original puede revocar")
            if registro["estado"] == "REVOCADA":
                raise ErrorValidacion("La constancia ya estaba revocada")
            if not isinstance(datos.get("motivo"), str) or not datos["motivo"].strip():
                raise ErrorValidacion("La revocación necesita un motivo")

    def _validar_multifirma(self, tx: dict, emisor: dict) -> None:
        if not isinstance(tx["firmas"], list):
            raise ErrorValidacion("'firmas' debe ser una lista")
        mensaje = canonical(cuerpo_firmable(tx))
        autorizadas = set(emisor["autoridades"])
        validas = set()
        for f in tx["firmas"]:
            if not isinstance(f, dict):
                raise ErrorValidacion("Firma mal formada")
            pub, firma = f.get("publica"), f.get("firma")
            if pub not in autorizadas:
                raise ErrorValidacion("Firma de una llave no autorizada")
            if not verificar_firma(pub, mensaje, firma or ""):
                raise ErrorValidacion("Firma inválida (datos alterados o firma falsa)")
            validas.add(pub)
        if len(validas) < emisor["umbral"]:
            raise ErrorValidacion(
                f"Firmas insuficientes: {len(validas)} de {emisor['umbral']} requeridas")

    @staticmethod
    def _aplicar(tx: dict, estado: dict, indice_bloque: int) -> None:
        doc = tx["datos"]["doc_hash"]
        if tx["tipo"] == "EMISION":
            estado[doc] = {"estado": "VIGENTE", "emisor": tx["emisor"],
                           "bloque": indice_bloque, "txid": tx["txid"],
                           "revocacion": None}
        else:
            estado[doc]["estado"] = "REVOCADA"
            estado[doc]["revocacion"] = {"bloque": indice_bloque,
                                         "txid": tx["txid"],
                                         "motivo": tx["datos"]["motivo"]}

    # -------------------------------------------------- validación de bloques
    def validar_bloque(self, bloque: dict, anterior: dict, estado: dict) -> dict:
        """Valida un bloque y devuelve el estado resultante (sin tocar el original)."""
        bloque = normalizar_bloque(bloque)
        if bloque["indice"] != anterior["indice"] + 1:
            raise ErrorValidacion("Índice de bloque incorrecto")
        if bloque["hash_anterior"] != hash_bloque(anterior):
            raise ErrorValidacion("El bloque no se enlaza con el anterior")
        if bloque["dificultad"] != self.dificultad:
            raise ErrorValidacion("Dificultad distinta a la de la red")
        h = hash_bloque(bloque)
        if not cumple_pow(h, self.dificultad):
            raise ErrorValidacion("El hash no cumple la prueba de trabajo")
        if not isinstance(bloque["timestamp"], int) or \
                bloque["timestamp"] < anterior["timestamp"] or \
                bloque["timestamp"] > ahora_ms() + MAX_SEGUNDOS_FUTURO * 1000:
            raise ErrorValidacion("Marca de tiempo del bloque inválida")
        txs = bloque["transacciones"]
        if len(txs) > MAX_TX_POR_BLOQUE:
            raise ErrorValidacion("Demasiadas transacciones en el bloque")
        if bloque["raiz_merkle"] != merkle.raiz([hash_tx_completa(t) for t in txs]):
            raise ErrorValidacion("La raíz de Merkle no coincide (transacciones alteradas)")
        nuevo = copy.deepcopy(estado)
        for tx in txs:
            self.validar_transaccion(tx, nuevo)
            self._aplicar(tx, nuevo, bloque["indice"])
        return nuevo

    def validar_cadena(self, cadena) -> dict:
        if not cadena:
            raise ErrorValidacion("Cadena vacía")
        g = cadena[0]
        try:
            mismo_genesis = hash_bloque(g) == hash_bloque(self.genesis) and \
                g.get("transacciones") == []
        except (KeyError, TypeError):
            mismo_genesis = False
        if not mismo_genesis:
            raise ErrorValidacion("El bloque génesis no corresponde a esta red")
        estado = {}
        for i in range(1, len(cadena)):
            try:
                estado = self.validar_bloque(cadena[i], cadena[i - 1], estado)
            except ErrorValidacion as e:
                raise ErrorValidacion(f"Bloque {i}: {e}") from e
        return estado

    # -------------------------------------------------- operaciones
    def _estado_con_pendientes(self) -> dict:
        estado = copy.deepcopy(self.estado)
        for tx in self.pendientes.values():
            self._aplicar(tx, estado, -1)
        return estado

    def agregar_transaccion(self, tx: dict) -> bool:
        """Valida y guarda en la mempool. Devuelve False si ya se conocía."""
        if isinstance(tx, dict):
            txid = tx.get("txid")
            # Solo se ignora si es exactamente la misma; una versión alterada
            # con el mismo txid se valida (y se rechaza).
            if txid in self.pendientes and self.pendientes[txid] == tx:
                return False
            if txid in self.confirmadas and txid == calcular_txid(tx):
                return False
        self.validar_transaccion(tx, self._estado_con_pendientes())
        self.pendientes[txid] = copy.deepcopy(tx)
        return True

    def minar(self, minero: str, progreso: dict = None) -> dict:
        """Mina un bloque. Si se pasa 'progreso', se va llenando con el nonce y
        el hash que se están probando para poder mostrar el minado en vivo."""
        # Se vuelven a validar las pendientes por si algo cambió.
        estado = copy.deepcopy(self.estado)
        elegidas = []
        for txid, tx in list(self.pendientes.items()):
            if len(elegidas) >= MAX_TX_POR_BLOQUE:
                break
            try:
                self.validar_transaccion(tx, estado)
            except ErrorValidacion:
                del self.pendientes[txid]
                continue
            self._aplicar(tx, estado, self.ultimo["indice"] + 1)
            elegidas.append(tx)

        bloque = {"indice": self.ultimo["indice"] + 1,
                  "timestamp": max(ahora_ms(), self.ultimo["timestamp"]),
                  "hash_anterior": hash_bloque(self.ultimo),
                  "raiz_merkle": merkle.raiz([hash_tx_completa(t) for t in elegidas]),
                  "dificultad": self.dificultad, "nonce": 0, "minero": minero,
                  "transacciones": elegidas}
        inicio = time.time()
        if progreso is not None:
            progreso.update(minando=True, indice=bloque["indice"], minero=minero,
                            dificultad=self.dificultad, inicio=inicio, nonce=0,
                            hash="", muestras=[], transacciones=len(elegidas))
        while True:
            h = hash_bloque(bloque)
            if cumple_pow(h, self.dificultad):
                break
            bloque["nonce"] += 1
            if progreso is not None and bloque["nonce"] % 2000 == 0:
                # Cada 2000 intentos se publica el avance (no en cada uno,
                # para no hacer más lento el minado).
                progreso["nonce"] = bloque["nonce"]
                progreso["hash"] = h
                progreso["muestras"] = (progreso["muestras"] + [[bloque["nonce"] - 1, h]])[-12:]
        if progreso is not None:
            progreso.update(minando=False, nonce=bloque["nonce"], hash=h,
                            segundos=round(time.time() - inicio, 2))
        self.agregar_bloque(bloque)
        return bloque

    def agregar_bloque(self, bloque: dict) -> str:
        """'agregado', 'conocido' o 'desconectado' (hace falta consenso)."""
        bloque = normalizar_bloque(bloque)
        i = bloque["indice"]
        if isinstance(i, int) and 0 <= i < len(self.cadena) and \
                hash_bloque(self.cadena[i]) == hash_bloque(bloque):
            if self.cadena[i]["transacciones"] != bloque["transacciones"]:
                raise ErrorValidacion("Mismo encabezado pero transacciones distintas: "
                                      "la raíz de Merkle no coincide (bloque alterado)")
            return "conocido"
        if i != self.ultimo["indice"] + 1 or \
                bloque["hash_anterior"] != hash_bloque(self.ultimo):
            # Puede ser válido pero de otra rama: se decide con consenso.
            return "desconectado"
        self.estado = self.validar_bloque(bloque, self.ultimo, self.estado)
        self.cadena.append(bloque)
        for tx in bloque["transacciones"]:
            self.confirmadas.add(tx["txid"])
            self.pendientes.pop(tx["txid"], None)
        return "agregado"

    def reemplazar_cadena(self, candidata) -> bool:
        """Regla de consenso: se adopta la cadena válida con más trabajo."""
        candidata = [normalizar_bloque(b) for b in candidata]
        if trabajo(candidata) <= trabajo(self.cadena):
            return False
        estado = self.validar_cadena(candidata)

        # Las transacciones de bloques que quedan fuera regresan a la mempool.
        nuevas = {tx["txid"] for b in candidata for tx in b["transacciones"]}
        huerfanas = [tx for b in self.cadena[1:] for tx in b["transacciones"]
                     if tx["txid"] not in nuevas]
        anteriores = list(self.pendientes.values())

        self.cadena = copy.deepcopy(candidata)
        self.estado = estado
        self.confirmadas = nuevas
        self.pendientes = {}
        for tx in huerfanas + anteriores:
            try:
                self.agregar_transaccion(tx)
            except ErrorValidacion:
                pass
        return True

    # -------------------------------------------------- consultas
    def buscar_documento(self, doc_hash: str):
        registro = self.estado.get(doc_hash)
        if registro is None:
            return None
        return {"estado": registro["estado"],
                "emision": self._evidencia(registro["bloque"], registro["txid"]),
                "revocacion": (self._evidencia(registro["revocacion"]["bloque"],
                                               registro["revocacion"]["txid"])
                               if registro["revocacion"] else None)}

    def _evidencia(self, indice: int, txid: str) -> dict:
        """Transacción + prueba de Merkle + encabezado: suficiente para que un
        cliente ligero compruebe la inclusión sin descargar la cadena."""
        bloque = self.cadena[indice]
        hashes = [hash_tx_completa(t) for t in bloque["transacciones"]]
        pos = next(k for k, t in enumerate(bloque["transacciones"])
                   if t["txid"] == txid)
        return {"transaccion": bloque["transacciones"][pos],
                "prueba_merkle": merkle.prueba(hashes, pos),
                "encabezado": encabezado(bloque),
                "hash_bloque": hash_bloque(bloque)}
