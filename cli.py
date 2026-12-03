"""Herramienta de línea de comandos de CertiChain.

Ejemplos:
  python cli.py generar-llave --nombre rectoria --salida llaves/rectoria.json
  python cli.py crear-red --emisor UA-FI --nombre-emisor "Facultad de Ingeniería" \
        --autoridades llaves/rectoria.json llaves/direccion.json llaves/escolar.json \
        --umbral 2 --salida red.json
  python cli.py emitir --archivo constancia.pdf --alumno "Ana López" --matricula 00123 \
        --programa "Ing. en Sistemas" --concepto "Constancia de estudios" \
        --firmantes llaves/rectoria.json llaves/escolar.json --nodo http://127.0.0.1:5001
  python cli.py minar --nodo http://127.0.0.1:5001
  python cli.py verificar --archivo constancia.pdf --config red.json \
        --nodos http://127.0.0.1:5001 http://127.0.0.1:5002
  python cli.py dividir-llave --keystore llaves/rectoria.json --partes 5 --umbral 3 --salida-dir partes
  python cli.py recuperar-llave --partes partes/parte_1.txt partes/parte_3.txt partes/parte_5.txt \
        --publica <hex> --salida llaves/rectoria_recuperada.json
"""
import argparse
import getpass
import json
import os
import sys
import time

import requests

from certichain import shamir
from certichain.blockchain import crear_transaccion, firmar_transaccion
from certichain.cliente import verificar_documento
from certichain.crypto_utils import (cargar_keystore, cifrar_llave, descifrar_llave,
                                     generar_llave, guardar_keystore, hash_archivo,
                                     privada_a_bytes, privada_desde_bytes, publica_hex)


def pedir_password(mensaje, confirmar=False):
    # Para pruebas automatizadas se permite pasarla por variable de entorno.
    valor = os.environ.get("CERTI_PASSWORD")
    if valor:
        return valor
    pw = getpass.getpass(mensaje)
    if confirmar and pw != getpass.getpass("Repite la contraseña: "):
        sys.exit("Las contraseñas no coinciden")
    return pw


def cmd_generar_llave(a):
    if os.path.exists(a.salida):
        sys.exit(f"{a.salida} ya existe, no se sobrescribe")
    os.makedirs(os.path.dirname(a.salida) or ".", exist_ok=True)
    priv = generar_llave()
    ks = cifrar_llave(priv, pedir_password(f"Contraseña para '{a.nombre}': ", True), a.nombre)
    guardar_keystore(ks, a.salida)
    print(f"Llave guardada (cifrada) en {a.salida}\nPública: {ks['publica']}")


def cmd_crear_red(a):
    publicas = [cargar_keystore(r)["publica"] for r in a.autoridades]
    if not 1 <= a.umbral <= len(publicas):
        sys.exit("El umbral debe estar entre 1 y el número de autoridades")
    config = {"nombre_red": a.nombre_red, "dificultad": a.dificultad,
              "genesis_timestamp": int(time.time() * 1000),
              "emisores": {a.emisor: {"nombre": a.nombre_emisor,
                                      "autoridades": publicas, "umbral": a.umbral}}}
    with open(a.salida, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
    print(f"Configuración de red escrita en {a.salida}")


def _firmar_y_enviar(tx, firmantes, nodo):
    for ruta in firmantes:
        ks = cargar_keystore(ruta)
        try:
            priv = descifrar_llave(ks, pedir_password(f"Contraseña de '{ks['nombre']}': "))
        except ValueError as e:
            sys.exit(str(e))
        firmar_transaccion(tx, priv)
        print(f"  firmado por {ks['nombre']}")
    r = requests.post(f"{nodo}/transacciones", json=tx, timeout=10)
    print(r.status_code, json.dumps(r.json(), indent=2, ensure_ascii=False))


def cmd_emitir(a):
    datos = {"doc_hash": hash_archivo(a.archivo), "alumno": a.alumno,
             "matricula": a.matricula, "programa": a.programa, "concepto": a.concepto}
    tx = crear_transaccion("EMISION", a.emisor, datos)
    print(f"Hash del documento: {datos['doc_hash']}")
    _firmar_y_enviar(tx, a.firmantes, a.nodo)


def cmd_revocar(a):
    doc = a.hash or hash_archivo(a.archivo)
    tx = crear_transaccion("REVOCACION", a.emisor, {"doc_hash": doc, "motivo": a.motivo})
    _firmar_y_enviar(tx, a.firmantes, a.nodo)


def cmd_minar(a):
    r = requests.post(f"{a.nodo}/minar", timeout=120)
    b = r.json()["bloque"]
    print(f"Bloque #{b['indice']} hash={b['hash']} nonce={b['nonce']} "
          f"transacciones={len(b['transacciones'])}")


def cmd_verificar(a):
    with open(a.config, encoding="utf-8") as f:
        config = json.load(f)
    veredicto, reporte = verificar_documento(config, hash_archivo(a.archivo), a.nodos)
    for nivel, texto in reporte:
        print(f"[{nivel:5}] {texto}")
    print(f"\nVEREDICTO: {veredicto}")


def cmd_dividir(a):
    ks = cargar_keystore(a.keystore)
    priv = descifrar_llave(ks, pedir_password(f"Contraseña de '{ks['nombre']}': "))
    partes = shamir.dividir(privada_a_bytes(priv), a.partes, a.umbral)
    os.makedirs(a.salida_dir, exist_ok=True)
    for p in partes:
        ruta = os.path.join(a.salida_dir, f"parte_{p[0]}.txt")
        with open(ruta, "w") as f:
            f.write(shamir.parte_a_texto(p))
    print(f"{a.partes} partes creadas en {a.salida_dir}; se necesitan {a.umbral} para recuperar.")
    print("Entrega cada parte a una persona distinta y borra esta carpeta.")


def cmd_recuperar(a):
    partes = []
    for ruta in a.partes:
        with open(ruta) as f:
            partes.append(shamir.texto_a_parte(f.read()))
    try:
        priv = privada_desde_bytes(shamir.reconstruir(partes))
    except ValueError as e:
        sys.exit(f"No se pudo recuperar: {e}")
    if publica_hex(priv) != a.publica:
        sys.exit("Las partes no corresponden a esa llave pública (faltan partes o son incorrectas)")
    ks = cifrar_llave(priv, pedir_password("Nueva contraseña: ", True), a.nombre)
    guardar_keystore(ks, a.salida)
    print(f"Llave recuperada y cifrada de nuevo en {a.salida}")


def main():
    p = argparse.ArgumentParser(description="CertiChain - constancias académicas en blockchain")
    s = p.add_subparsers(dest="comando", required=True)

    c = s.add_parser("generar-llave"); c.set_defaults(f=cmd_generar_llave)
    c.add_argument("--nombre", required=True); c.add_argument("--salida", required=True)

    c = s.add_parser("crear-red"); c.set_defaults(f=cmd_crear_red)
    c.add_argument("--nombre-red", default="CertiChain Anáhuac")
    c.add_argument("--emisor", default="UA-FI")
    c.add_argument("--nombre-emisor", default="Facultad de Ingeniería")
    c.add_argument("--autoridades", nargs="+", required=True)
    c.add_argument("--umbral", type=int, default=2)
    c.add_argument("--dificultad", type=int, default=4)
    c.add_argument("--salida", default="red.json")

    for nombre, fn in (("emitir", cmd_emitir), ("revocar", cmd_revocar)):
        c = s.add_parser(nombre); c.set_defaults(f=fn)
        c.add_argument("--emisor", default="UA-FI")
        c.add_argument("--firmantes", nargs="+", required=True)
        c.add_argument("--nodo", default="http://127.0.0.1:5001")
        c.add_argument("--archivo")
        if nombre == "emitir":
            for campo in ("alumno", "matricula", "programa", "concepto"):
                c.add_argument(f"--{campo}", required=True)
        else:
            c.add_argument("--hash"); c.add_argument("--motivo", required=True)

    c = s.add_parser("minar"); c.set_defaults(f=cmd_minar)
    c.add_argument("--nodo", default="http://127.0.0.1:5001")

    c = s.add_parser("verificar"); c.set_defaults(f=cmd_verificar)
    c.add_argument("--archivo", required=True); c.add_argument("--config", default="red.json")
    c.add_argument("--nodos", nargs="+", default=["http://127.0.0.1:5001"])

    c = s.add_parser("dividir-llave"); c.set_defaults(f=cmd_dividir)
    c.add_argument("--keystore", required=True); c.add_argument("--partes", type=int, default=5)
    c.add_argument("--umbral", type=int, default=3); c.add_argument("--salida-dir", default="partes")

    c = s.add_parser("recuperar-llave"); c.set_defaults(f=cmd_recuperar)
    c.add_argument("--partes", nargs="+", required=True); c.add_argument("--publica", required=True)
    c.add_argument("--nombre", default="recuperada"); c.add_argument("--salida", required=True)

    a = p.parse_args()
    if a.comando == "emitir" and not a.archivo:
        p.error("emitir necesita --archivo")
    if a.comando == "revocar" and not (a.archivo or a.hash):
        p.error("revocar necesita --archivo o --hash")
    a.f(a)


if __name__ == "__main__":
    main()
