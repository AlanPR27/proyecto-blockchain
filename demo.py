"""Demostración completa de CertiChain de principio a fin.

Levanta 4 nodos locales (puertos 5001-5004) y recorre el caso de uso:
llaves cifradas, multifirma, minado, replicación, verificación ligera,
rechazo de datos alterados, conflicto de cadenas, revocación y Shamir.

    python demo.py
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import time

import requests

from certichain import shamir
from certichain.blockchain import (Blockchain, ErrorValidacion, crear_transaccion,
                                   firmar_transaccion)
from certichain.cliente import verificar_documento
from certichain.crypto_utils import (cargar_keystore, cifrar_llave, descifrar_llave,
                                     generar_llave, guardar_keystore, hash_archivo,
                                     privada_a_bytes, privada_desde_bytes, publica_hex)

BASE = 5001
NODOS = [f"http://127.0.0.1:{BASE + i}" for i in range(4)]
PASSWORDS = {"rectoria": "Rectoria#2026", "direccion": "Direccion#2026",
             "escolar": "Escolar#2026"}


def titulo(t):
    print("\n" + "=" * 70 + f"\n {t}\n" + "=" * 70)


def esperar_nodo(url):
    for _ in range(50):
        try:
            requests.get(url, timeout=1)
            return
        except requests.RequestException:
            time.sleep(0.2)
    raise RuntimeError(f"El nodo {url} no arrancó")


def resumen(url):
    i = requests.get(url, timeout=5).json()
    return f"{url}  bloques={i['longitud']}  ultimo={i['ultimo_hash'][:12]}..."


def main():
    trabajo_dir = tempfile.mkdtemp(prefix="certichain_")
    procesos = []
    try:
        titulo("1. Llaves de las autoridades (cifradas con scrypt + AES-GCM)")
        rutas = {}
        for nombre, pw in PASSWORDS.items():
            ks = cifrar_llave(generar_llave(), pw, nombre)
            rutas[nombre] = os.path.join(trabajo_dir, f"{nombre}.json")
            guardar_keystore(ks, rutas[nombre])
            print(f"  {nombre:10} pública={ks['publica'][:20]}...  (privada cifrada)")
        try:
            descifrar_llave(cargar_keystore(rutas["rectoria"]), "contraseña-mala")
        except ValueError as e:
            print(f"  Contraseña incorrecta -> {e}")

        config = {"nombre_red": "CertiChain Anáhuac (demo)", "dificultad": 4,
                  "genesis_timestamp": int(time.time() * 1000),
                  "emisores": {"UA-FI": {"nombre": "Facultad de Ingeniería",
                                         "autoridades": [cargar_keystore(r)["publica"]
                                                         for r in rutas.values()],
                                         "umbral": 2}}}
        ruta_config = os.path.join(trabajo_dir, "red.json")
        with open(ruta_config, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False)
        print("  Red configurada: emisor UA-FI, multifirma 2 de 3")

        titulo("2. Arranque de 3 nodos conectados (el 4o queda aislado)")
        for i, url in enumerate(NODOS):
            pares = [n for n in NODOS[:3] if n != url] if i < 3 else []
            procesos.append(subprocess.Popen(
                [sys.executable, "-m", "certichain.node", "--puerto", str(BASE + i),
                 "--config", ruta_config, "--nombre", f"nodo{i + 1}", "--nodos", *pares],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                cwd=os.path.dirname(os.path.abspath(__file__))))
        for url in NODOS:
            esperar_nodo(url)
        for url in NODOS:
            print("  " + resumen(url))

        def llave(nombre):
            return descifrar_llave(cargar_keystore(rutas[nombre]), PASSWORDS[nombre])

        titulo("3. Emisión de una constancia con multifirma")
        doc = os.path.join(trabajo_dir, "constancia_ana.txt")
        with open(doc, "w", encoding="utf-8") as f:
            f.write("CONSTANCIA DE ESTUDIOS\nAna López Ruiz, matrícula 00451234,\n"
                    "es alumna regular de Ingeniería en Sistemas.\n")
        datos = {"doc_hash": hash_archivo(doc), "alumno": "Ana López Ruiz",
                 "matricula": "00451234", "programa": "Ingeniería en Sistemas",
                 "concepto": "Constancia de estudios"}

        tx1 = firmar_transaccion(crear_transaccion("EMISION", "UA-FI", datos), llave("rectoria"))
        r = requests.post(NODOS[0] + "/transacciones", json=tx1).json()
        print(f"  Con 1 firma      -> aceptada={r['aceptada']}  ({r.get('motivo')})")

        firmar_transaccion(tx1, llave("escolar"))
        r = requests.post(NODOS[0] + "/transacciones", json=tx1).json()
        print(f"  Con 2 firmas     -> aceptada={r['aceptada']}")

        falsa = copy.deepcopy(tx1)
        falsa["datos"]["alumno"] = "Pedro Falso"
        r = requests.post(NODOS[1] + "/transacciones", json=falsa).json()
        print(f"  Datos alterados  -> aceptada={r['aceptada']}  ({r.get('motivo')})")

        tx_luis = crear_transaccion("EMISION", "UA-FI", {
            "doc_hash": "%064x" % 0xC0FFEE, "alumno": "Luis Mendoza Pérez",
            "matricula": "00459876", "programa": "Ingeniería Industrial",
            "concepto": "Constancia de servicio social"})
        firmar_transaccion(tx_luis, llave("direccion"))
        firmar_transaccion(tx_luis, llave("escolar"))
        r = requests.post(NODOS[2] + "/transacciones", json=tx_luis).json()
        print(f"  Otra constancia (nodo 3) -> aceptada={r['aceptada']}")

        pend = [len(requests.get(u + "/transacciones/pendientes").json()) for u in NODOS[:3]]
        print(f"  Pendientes en nodos 1-3 (difusión): {pend}")

        titulo("4. Minado (PoW) en el nodo 2 y replicación")
        t0 = time.time()
        b = requests.post(NODOS[1] + "/minar", timeout=120).json()["bloque"]
        print(f"  Bloque #{b['indice']} nonce={b['nonce']} hash={b['hash'][:20]}... "
              f"({time.time() - t0:.2f}s)")
        for url in NODOS:
            print("  " + resumen(url))

        titulo("5. Verificación ligera (prueba de Merkle + consulta a varios nodos)")
        veredicto, rep = verificar_documento(config, hash_archivo(doc), NODOS[:3])
        for nivel, texto in rep:
            print(f"  [{nivel:5}] {texto}")
        print(f"  VEREDICTO: {veredicto}")

        doc_falso = os.path.join(trabajo_dir, "constancia_editada.txt")
        with open(doc, encoding="utf-8") as f:
            contenido = f.read().replace("regular", "regular con promedio 10")
        with open(doc_falso, "w", encoding="utf-8") as f:
            f.write(contenido)
        veredicto, _ = verificar_documento(config, hash_archivo(doc_falso), NODOS[:3])
        print(f"  Archivo editado a mano -> VEREDICTO: {veredicto}")

        titulo("6. Rechazo de bloques y cadenas alteradas")
        cadena = requests.get(NODOS[0] + "/cadena").json()["cadena"]
        alterado = copy.deepcopy(cadena[1])
        alterado["transacciones"][0]["datos"]["programa"] = "Medicina"
        r = requests.post(NODOS[2] + "/bloques", json=alterado).json()
        print(f"  Bloque con datos cambiados -> {r}")
        bc_local = Blockchain(config)
        try:
            bc_local.validar_cadena(cadena[:1] + [alterado])
        except ErrorValidacion as e:
            print(f"  Validación de cadena completa -> {e}")
        print(f"  ¿Cadena del nodo 3 sigue válida? {requests.get(NODOS[2] + '/cadena/validar').json()}")

        titulo("7. Conflicto de cadenas y consenso (gana la de más trabajo)")
        requests.post(NODOS[3] + "/minar", timeout=120)
        print("  Nodo 4 aislado minó su propio bloque:")
        print("  " + resumen(NODOS[3]))
        requests.post(NODOS[0] + "/minar", timeout=120)
        print("  La red principal ya tiene 3 bloques:")
        print("  " + resumen(NODOS[0]))
        requests.post(NODOS[3] + "/nodos/registrar", json={"nodos": NODOS[:3]})
        r = requests.post(NODOS[3] + "/consenso").json()
        print(f"  Nodo 4 se conecta y ejecuta consenso -> reemplazada={r['reemplazada']}")
        for url in NODOS:
            print("  " + resumen(url))

        titulo("8. Revocación de la constancia")
        tx2 = crear_transaccion("REVOCACION", "UA-FI",
                                {"doc_hash": datos["doc_hash"], "motivo": "Baja del alumno"})
        firmar_transaccion(tx2, llave("direccion"))
        firmar_transaccion(tx2, llave("rectoria"))
        print(f"  Enviada al nodo 4: {requests.post(NODOS[3] + '/transacciones', json=tx2).json()['aceptada']}")
        requests.post(NODOS[2] + "/minar", timeout=120)
        veredicto, rep = verificar_documento(config, datos["doc_hash"], NODOS)
        print(f"  {rep[-1][1]}\n  VEREDICTO: {veredicto}")

        titulo("9. Respaldo de la llave de Rectoría con Shamir (3 de 5)")
        priv = llave("rectoria")
        partes = shamir.dividir(privada_a_bytes(priv), 5, 3)
        for p in partes:
            print(f"  parte {p[0]}: {shamir.parte_a_texto(p)[:40]}...")
        rec = privada_desde_bytes(shamir.reconstruir([partes[0], partes[2], partes[4]]))
        print(f"  Con partes 1,3,5 -> misma llave pública: {publica_hex(rec) == publica_hex(priv)}")
        try:
            rec2 = privada_desde_bytes(shamir.reconstruir(partes[:2]))
            print(f"  Con solo 2 partes -> misma llave: {publica_hex(rec2) == publica_hex(priv)}")
        except ValueError as e:
            print(f"  Con solo 2 partes -> {e}")

        titulo("Estado final de la red")
        for url in NODOS:
            print("  " + resumen(url))
    finally:
        for p in procesos:
            p.terminate()
        for p in procesos:
            p.wait(timeout=5)


if __name__ == "__main__":
    main()
