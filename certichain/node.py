"""Nodo de la red CertiChain (servidor HTTP con Flask).

Cada nodo guarda una copia completa de la cadena, recibe transacciones y
bloques, los reenvía a sus pares y aplica la regla de consenso cuando detecta
que otro nodo tiene una cadena distinta.

Uso:
    python -m certichain.node --puerto 5001 --config red.json \
        --nodos http://127.0.0.1:5002 http://127.0.0.1:5003
"""
import argparse
import json
import os
import threading

import requests
from flask import Flask, jsonify, request

from .blockchain import (Blockchain, ErrorValidacion, bloque_publico,
                         hash_bloque, normalizar_bloque, trabajo)

TIMEOUT = 5


def crear_app(config: dict, url_propia: str, nodos_iniciales=(), nombre=None,
              archivo_cadena=None):
    app = Flask(__name__)
    app.json.ensure_ascii = False
    bc = Blockchain(config)
    candado = threading.Lock()
    pares = {n.rstrip("/") for n in nodos_iniciales} - {url_propia}
    nombre = nombre or url_propia
    progreso = {"minando": False}   # avance del minado, se lee sin candado

    # Persistencia: la cadena se guarda en disco y se revalida al cargarla.
    if archivo_cadena and os.path.exists(archivo_cadena):
        try:
            with open(archivo_cadena, encoding="utf-8") as f:
                bc.reemplazar_cadena(json.load(f))
        except (ErrorValidacion, ValueError, OSError) as e:
            print(f"No se cargó la cadena guardada: {e}")

    def guardar():
        # Se llama con el candado tomado.
        if not archivo_cadena:
            return
        temporal = archivo_cadena + ".tmp"
        with open(temporal, "w", encoding="utf-8") as f:
            json.dump(bc.cadena, f, ensure_ascii=False)
        os.replace(temporal, archivo_cadena)

    def difundir(ruta, payload):
        # Se llama sin tener el candado para evitar bloqueos entre nodos.
        for par in list(pares):
            try:
                requests.post(par + ruta, json=payload, timeout=TIMEOUT)
            except requests.RequestException:
                pass  # un nodo caído no debe detener a los demás

    def consenso():
        resultado = {"reemplazada": False, "rechazadas": []}
        for par in list(pares):
            try:
                r = requests.get(par + "/cadena", timeout=TIMEOUT)
                r.raise_for_status()
                candidata = r.json()["cadena"]
            except (requests.RequestException, ValueError, KeyError):
                continue
            with candado:
                try:
                    if bc.reemplazar_cadena(candidata):
                        guardar()
                        resultado["reemplazada"] = True
                        resultado["fuente"] = par
                except ErrorValidacion as e:
                    resultado["rechazadas"].append({"nodo": par, "motivo": str(e)})
        with candado:
            resultado["longitud"] = len(bc.cadena)
            resultado["ultimo_hash"] = hash_bloque(bc.ultimo)
        return resultado

    @app.get("/")
    def info():
        with candado:
            return jsonify({"nodo": nombre, "url": url_propia,
                            "red": config.get("nombre_red"),
                            "longitud": len(bc.cadena), "trabajo": trabajo(bc.cadena),
                            "ultimo_hash": hash_bloque(bc.ultimo),
                            "pendientes": len(bc.pendientes), "pares": sorted(pares)})

    @app.get("/cadena")
    def cadena():
        with candado:
            return jsonify({"longitud": len(bc.cadena), "trabajo": trabajo(bc.cadena),
                            "cadena": [bloque_publico(b) for b in bc.cadena]})

    @app.get("/cadena/validar")
    def validar():
        with candado:
            try:
                bc.validar_cadena(bc.cadena)
                return jsonify({"valida": True})
            except ErrorValidacion as e:
                return jsonify({"valida": False, "motivo": str(e)})

    @app.post("/cadena/validar")
    def validar_externa():
        """Valida una cadena que alguien envía, sin adoptarla."""
        candidata = request.get_json(silent=True)
        try:
            if not isinstance(candidata, list):
                raise ErrorValidacion("Se esperaba una lista de bloques")
            bc.validar_cadena([normalizar_bloque(b) for b in candidata])
            return jsonify({"valida": True})
        except ErrorValidacion as e:
            return jsonify({"valida": False, "motivo": str(e)}), 400

    @app.get("/bloque/<int:indice>")
    def bloque(indice):
        with candado:
            if not 0 <= indice < len(bc.cadena):
                return jsonify({"error": "No existe ese bloque"}), 404
            return jsonify(bloque_publico(bc.cadena[indice]))

    @app.post("/transacciones")
    def nueva_tx():
        tx = request.get_json(silent=True)
        with candado:
            try:
                nueva = bc.agregar_transaccion(tx)
            except ErrorValidacion as e:
                return jsonify({"aceptada": False, "motivo": str(e)}), 400
        if nueva:
            difundir("/transacciones", tx)
        return jsonify({"aceptada": True, "nueva": nueva, "txid": tx["txid"]}), 201

    @app.get("/transacciones/pendientes")
    def pendientes():
        with candado:
            return jsonify(list(bc.pendientes.values()))

    @app.post("/minar")
    def minar():
        with candado:
            nuevo = bc.minar(nombre, progreso)
            guardar()
        difundir("/bloques", nuevo)
        return jsonify({"mensaje": "Bloque minado", "bloque": bloque_publico(nuevo)}), 201

    @app.get("/minado")
    def minado():
        # Sin candado a propósito: mientras se mina, el candado está tomado.
        return jsonify(dict(progreso))

    @app.post("/bloques")
    def recibir_bloque():
        b = request.get_json(silent=True)
        with candado:
            try:
                resultado = bc.agregar_bloque(b)
                if resultado == "agregado":
                    guardar()
            except ErrorValidacion as e:
                return jsonify({"aceptado": False, "motivo": str(e)}), 400
        if resultado == "agregado":
            difundir("/bloques", b)
        elif resultado == "desconectado":
            r = consenso()
            return jsonify({"aceptado": r["reemplazada"], "resultado": "consenso",
                            "detalle": r})
        return jsonify({"aceptado": True, "resultado": resultado})

    @app.post("/nodos/registrar")
    def registrar():
        datos = request.get_json(silent=True) or {}
        nuevos = [n.rstrip("/") for n in datos.get("nodos", [])
                  if isinstance(n, str) and n.startswith("http")]
        for n in nuevos:
            if n != url_propia:
                pares.add(n)
        if datos.get("reciproco", True):
            for n in nuevos:
                try:
                    requests.post(n + "/nodos/registrar",
                                  json={"nodos": [url_propia], "reciproco": False},
                                  timeout=TIMEOUT)
                except requests.RequestException:
                    pass
        return jsonify({"pares": sorted(pares)})

    @app.get("/nodos")
    def nodos():
        return jsonify({"pares": sorted(pares)})

    @app.post("/consenso")
    def consenso_ruta():
        return jsonify(consenso())

    @app.get("/verificar/<doc_hash>")
    def verificar(doc_hash):
        with candado:
            evidencia = bc.buscar_documento(doc_hash.lower())
        if evidencia is None:
            return jsonify({"encontrado": False}), 404
        return jsonify({"encontrado": True, **evidencia})

    app.config["blockchain"] = bc
    app.config["consenso"] = consenso
    return app


def main():
    p = argparse.ArgumentParser(description="Nodo de la red CertiChain")
    p.add_argument("--puerto", type=int, required=True)
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--config", default="red.json")
    p.add_argument("--nodos", nargs="*", default=[])
    p.add_argument("--nombre")
    p.add_argument("--archivo-cadena", help="archivo donde se guarda la cadena")
    a = p.parse_args()
    with open(a.config, encoding="utf-8") as f:
        config = json.load(f)
    url = f"http://{a.host}:{a.puerto}"
    app = crear_app(config, url, a.nodos, a.nombre or f"nodo-{a.puerto}",
                    a.archivo_cadena)
    # Al arrancar, el nodo se sincroniza con la red.
    threading.Timer(1.0, app.config["consenso"]).start()
    app.run(host=a.host, port=a.puerto, threaded=True)


if __name__ == "__main__":
    main()
