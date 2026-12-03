"""Verificador ligero de constancias (agregado particular del proyecto).

Cualquier persona (por ejemplo, una empresa que recibe la constancia de un
egresado) puede comprobar que el archivo es auténtico sin descargar toda la
cadena ni confiar ciegamente en un solo nodo:

 1. Calcula el SHA-256 del archivo que tiene en la mano.
 2. Pide al nodo la evidencia: transacción, prueba de Merkle y encabezado.
 3. Verifica localmente las firmas (multifirma), la prueba de Merkle y la
    prueba de trabajo del encabezado.
 4. Pregunta a otros nodos si ese bloque está en su cadena (mismo hash).
"""
import requests

from . import merkle
from .blockchain import (Blockchain, ErrorValidacion, cumple_pow, hash_bloque,
                         hash_tx_completa)

TIMEOUT = 5


def _revisar_evidencia(bc: Blockchain, ev: dict, doc_hash: str, nodos, reporte):
    tx = ev["transaccion"]
    enc = ev["encabezado"]

    if tx["datos"].get("doc_hash") != doc_hash:
        reporte.append(("FALLA", "La transacción no corresponde a este archivo"))
        return False
    try:
        bc.validar_transaccion(tx, estado={} if tx["tipo"] == "EMISION" else
                               {doc_hash: {"emisor": tx["emisor"], "estado": "VIGENTE"}})
        reporte.append(("OK", f"{len(tx['firmas'])} firmas válidas de autoridades de {tx['emisor']}"))
    except ErrorValidacion as e:
        reporte.append(("FALLA", f"Firmas/transacción: {e}"))
        return False

    if not merkle.verificar_prueba(hash_tx_completa(tx), ev["prueba_merkle"], enc["raiz_merkle"]):
        reporte.append(("FALLA", "La prueba de Merkle no lleva a la raíz del bloque"))
        return False
    reporte.append(("OK", f"Prueba de Merkle correcta ({len(ev['prueba_merkle'])} pasos)"))

    h = hash_bloque({**enc, "transacciones": []})
    if h != ev["hash_bloque"] or not cumple_pow(h, bc.dificultad):
        reporte.append(("FALLA", "El encabezado no cumple la prueba de trabajo"))
        return False
    reporte.append(("OK", f"Bloque #{enc['indice']} con PoW válida ({h[:16]}...)"))

    confirmaciones = 0
    for n in nodos:
        try:
            r = requests.get(f"{n}/bloque/{enc['indice']}", timeout=TIMEOUT)
            if r.ok and r.json().get("hash") == h:
                confirmaciones += 1
        except (requests.RequestException, ValueError):
            pass
    reporte.append(("OK" if confirmaciones == len(nodos) else "AVISO",
                    f"{confirmaciones} de {len(nodos)} nodos tienen ese bloque"))
    return confirmaciones > len(nodos) // 2


def verificar_documento(config: dict, doc_hash: str, nodos):
    """Devuelve (veredicto, reporte). Veredicto: AUTENTICA, REVOCADA,
    NO_REGISTRADA o NO_CONFIABLE."""
    bc = Blockchain(config)
    reporte = [("INFO", f"SHA-256 del archivo: {doc_hash}")]
    try:
        r = requests.get(f"{nodos[0]}/verificar/{doc_hash}", timeout=TIMEOUT)
    except requests.RequestException as e:
        return "NO_CONFIABLE", reporte + [("FALLA", f"No se pudo contactar al nodo: {e}")]
    if r.status_code == 404:
        return "NO_REGISTRADA", reporte + [("FALLA", "El hash no está en la cadena")]
    datos = r.json()

    if not _revisar_evidencia(bc, datos["emision"], doc_hash, nodos, reporte):
        return "NO_CONFIABLE", reporte
    d = datos["emision"]["transaccion"]["datos"]
    reporte.append(("INFO", f"Alumno: {d['alumno']} ({d['matricula']}) - {d['programa']}"))
    reporte.append(("INFO", f"Concepto: {d['concepto']}"))

    if datos.get("revocacion"):
        reporte.append(("INFO", "Se encontró una revocación, verificándola..."))
        if _revisar_evidencia(bc, datos["revocacion"], doc_hash, nodos, reporte):
            motivo = datos["revocacion"]["transaccion"]["datos"]["motivo"]
            reporte.append(("AVISO", f"Constancia REVOCADA. Motivo: {motivo}"))
            return "REVOCADA", reporte
        return "NO_CONFIABLE", reporte
    return "AUTENTICA", reporte
