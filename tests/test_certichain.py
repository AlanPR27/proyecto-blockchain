import copy
import time

import pytest

from certichain import merkle, shamir
from certichain.blockchain import (Blockchain, ErrorValidacion, crear_transaccion,
                                   firmar_transaccion, hash_bloque)
from certichain.crypto_utils import (cifrar_llave, descifrar_llave, generar_llave,
                                     privada_a_bytes, publica_hex)


@pytest.fixture
def red():
    llaves = [generar_llave() for _ in range(3)]
    config = {"nombre_red": "test", "dificultad": 2, "genesis_timestamp": 1,
              "emisores": {"UA": {"nombre": "U", "umbral": 2,
                                  "autoridades": [publica_hex(k) for k in llaves]}}}
    return config, llaves


def emision(llaves, doc="a" * 64, firmantes=(0, 1)):
    tx = crear_transaccion("EMISION", "UA", {"doc_hash": doc, "alumno": "Ana",
                                              "matricula": "1", "programa": "ISC",
                                              "concepto": "Estudios"})
    for i in firmantes:
        firmar_transaccion(tx, llaves[i])
    return tx


# ----------------------------------------------------------- keystore
def test_keystore_descifra_con_password_correcta():
    k = generar_llave()
    ks = cifrar_llave(k, "password123")
    assert publica_hex(descifrar_llave(ks, "password123")) == publica_hex(k)
    assert privada_a_bytes(k).hex() not in str(ks)


def test_keystore_rechaza_password_mala_y_alteraciones():
    ks = cifrar_llave(generar_llave(), "password123")
    with pytest.raises(ValueError):
        descifrar_llave(ks, "otra-cosa-123")
    ks2 = copy.deepcopy(ks)
    ks2["publica"] = publica_hex(generar_llave())
    with pytest.raises(ValueError):
        descifrar_llave(ks2, "password123")
    with pytest.raises(ValueError):
        cifrar_llave(generar_llave(), "corta")


# ----------------------------------------------------------- shamir
def test_shamir_k_de_n():
    secreto = privada_a_bytes(generar_llave())
    partes = shamir.dividir(secreto, 5, 3)
    assert shamir.reconstruir(partes[2:]) == secreto
    assert shamir.reconstruir([partes[0], partes[4], partes[1]]) == secreto
    with pytest.raises(ValueError):
        shamir.reconstruir(partes[:2])
    texto = shamir.parte_a_texto(partes[0])
    assert shamir.texto_a_parte(texto) == partes[0]


# ----------------------------------------------------------- merkle
@pytest.mark.parametrize("n", [1, 2, 3, 5, 8])
def test_merkle_pruebas(n):
    hs = [f"{i:064x}" for i in range(n)]
    r = merkle.raiz(hs)
    for i in range(n):
        assert merkle.verificar_prueba(hs[i], merkle.prueba(hs, i), r)
    assert not merkle.verificar_prueba("f" * 64, merkle.prueba(hs, 0), r)


# ----------------------------------------------------------- transacciones
def test_multifirma(red):
    config, llaves = red
    bc = Blockchain(config)
    with pytest.raises(ErrorValidacion, match="insuficientes"):
        bc.agregar_transaccion(emision(llaves, firmantes=(0,)))
    tx = emision(llaves, firmantes=(0,))
    tx["firmas"].append(copy.deepcopy(tx["firmas"][0]))  # misma firma dos veces
    with pytest.raises(ErrorValidacion, match="insuficientes"):
        bc.agregar_transaccion(tx)
    externo = emision(llaves, firmantes=(0,))
    firmar_transaccion(externo, generar_llave())
    with pytest.raises(ErrorValidacion, match="no autorizada"):
        bc.agregar_transaccion(externo)
    assert bc.agregar_transaccion(emision(llaves))


def test_rechaza_datos_alterados(red):
    config, llaves = red
    bc = Blockchain(config)
    tx = emision(llaves)
    tx["datos"]["alumno"] = "Otro"
    with pytest.raises(ErrorValidacion, match="txid"):
        bc.agregar_transaccion(tx)
    original = emision(llaves, doc="c" * 64)
    assert bc.agregar_transaccion(original)
    alterada = copy.deepcopy(original)
    alterada["datos"]["alumno"] = "Otro"      # mismo txid que una pendiente
    with pytest.raises(ErrorValidacion, match="txid"):
        bc.agregar_transaccion(alterada)
    assert not bc.agregar_transaccion(copy.deepcopy(original))  # repetida exacta
    tx = emision(llaves)
    tx["datos"]["alumno"] = "Otro"
    tx["txid"] = __import__("certichain.blockchain", fromlist=["x"]).calcular_txid(tx)
    with pytest.raises(ErrorValidacion, match="Firma inválida"):
        bc.agregar_transaccion(tx)


def test_no_duplicados_y_revocacion(red):
    config, llaves = red
    bc = Blockchain(config)
    bc.agregar_transaccion(emision(llaves))
    with pytest.raises(ErrorValidacion, match="ya fue registrada"):
        bc.agregar_transaccion(emision(llaves, firmantes=(1, 2)))
    bc.minar("m")
    assert bc.buscar_documento("a" * 64)["estado"] == "VIGENTE"
    rev = crear_transaccion("REVOCACION", "UA", {"doc_hash": "a" * 64, "motivo": "error"})
    firmar_transaccion(rev, llaves[0]); firmar_transaccion(rev, llaves[2])
    bc.agregar_transaccion(rev)
    bc.minar("m")
    assert bc.buscar_documento("a" * 64)["estado"] == "REVOCADA"
    rev2 = crear_transaccion("REVOCACION", "UA", {"doc_hash": "a" * 64, "motivo": "x"})
    firmar_transaccion(rev2, llaves[0]); firmar_transaccion(rev2, llaves[1])
    with pytest.raises(ErrorValidacion, match="ya estaba revocada"):
        bc.agregar_transaccion(rev2)


# ----------------------------------------------------------- bloques y cadena
def test_cadena_alterada_se_detecta(red):
    config, llaves = red
    bc = Blockchain(config)
    bc.agregar_transaccion(emision(llaves))
    bc.minar("m")
    bc.minar("m")
    bc.validar_cadena(bc.cadena)

    c = copy.deepcopy(bc.cadena)
    c[1]["transacciones"][0]["datos"]["programa"] = "Medicina"
    with pytest.raises(ErrorValidacion, match="Bloque 1"):
        bc.validar_cadena(c)

    c = copy.deepcopy(bc.cadena)
    c[1]["nonce"] += 1
    with pytest.raises(ErrorValidacion):
        bc.validar_cadena(c)

    c = copy.deepcopy(bc.cadena)
    c[2]["hash_anterior"] = "0" * 64
    with pytest.raises(ErrorValidacion):
        bc.validar_cadena(c)


def test_bloque_alterado_rechazado_al_recibirlo(red):
    config, llaves = red
    a, b = Blockchain(config), Blockchain(config)
    a.agregar_transaccion(emision(llaves))
    bloque = a.minar("a")
    malo = copy.deepcopy(bloque)
    malo["transacciones"][0]["datos"]["alumno"] = "Otro"
    with pytest.raises(ErrorValidacion):
        b.agregar_bloque(malo)
    assert b.agregar_bloque(bloque) == "agregado"
    assert b.agregar_bloque(bloque) == "conocido"
    with pytest.raises(ErrorValidacion):
        b.agregar_bloque(malo)


def test_genesis_de_otra_red(red):
    config, _ = red
    otra = dict(config, genesis_timestamp=2)
    with pytest.raises(ErrorValidacion, match="génesis"):
        Blockchain(config).validar_cadena(Blockchain(otra).cadena)


def test_consenso_gana_mas_trabajo_y_recupera_transacciones(red):
    config, llaves = red
    a, b = Blockchain(config), Blockchain(config)
    a.agregar_transaccion(emision(llaves))
    a.minar("a")                       # a: 1 bloque con la constancia
    b.minar("b"); b.minar("b")         # b: 2 bloques vacíos
    assert a.agregar_bloque(b.cadena[1]) == "desconectado"
    assert not b.reemplazar_cadena(a.cadena)   # menos trabajo: se ignora
    assert a.reemplazar_cadena(b.cadena)       # más trabajo: se adopta
    assert hash_bloque(a.ultimo) == hash_bloque(b.ultimo)
    assert len(a.pendientes) == 1              # la tx regresó a la mempool
    a.minar("a")
    assert a.buscar_documento("a" * 64)["estado"] == "VIGENTE"


def test_empate_conserva_cadena_propia(red):
    config, _ = red
    a, b = Blockchain(config), Blockchain(config)
    a.minar("a"); b.minar("b")
    assert not a.reemplazar_cadena(b.cadena)


def test_timestamp_futuro_rechazado(red):
    config, llaves = red
    bc = Blockchain(config)
    tx = crear_transaccion("EMISION", "UA", {"doc_hash": "b" * 64, "alumno": "A",
                                              "matricula": "1", "programa": "P",
                                              "concepto": "C"})
    tx["timestamp"] = int(time.time() * 1000) + 3_600_000
    tx["txid"] = __import__("certichain.blockchain", fromlist=["x"]).calcular_txid(tx)
    firmar_transaccion(tx, llaves[0]); firmar_transaccion(tx, llaves[1])
    with pytest.raises(ErrorValidacion, match="tiempo"):
        bc.agregar_transaccion(tx)
