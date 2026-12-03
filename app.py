"""Panel web de CertiChain.

Ejecuta:  flask run      (abre http://127.0.0.1:5000)
   o bien: python app.py  (abre http://127.0.0.1:8000)

El panel enciende los 3 nodos de la red, y desde el navegador se puede
configurar la red, emitir, minar, verificar, revocar, ver la cadena,
probar ataques y usar Shamir.
"""
import atexit
import copy
import hashlib
import json
import os
import subprocess
import sys
import threading
import time
import webbrowser

import requests
from flask import Flask, redirect, render_template_string, request, url_for

from certichain import merkle, shamir
from certichain.blockchain import (calcular_txid, crear_transaccion, cuerpo_firmable,
                                   cumple_pow, firmar_transaccion, hash_bloque,
                                   hash_tx_completa)
from certichain.cliente import verificar_documento
from certichain.crypto_utils import (canonical, cargar_keystore, cifrar_llave, descifrar_llave,
                                     generar_llave, guardar_keystore, privada_a_bytes,
                                     privada_desde_bytes, publica_hex, verificar_firma, firmar)

BASE = os.path.dirname(os.path.abspath(__file__))
DATOS = os.path.join(BASE, "datos")
LLAVES = os.path.join(DATOS, "llaves")
RED = os.path.join(DATOS, "red.json")
AUTORIDADES = ["rectoria", "direccion", "escolar"]
NOMBRES = {"rectoria": "Rectoría", "direccion": "Dirección", "escolar": "Servicios Escolares"}
NODOS = ["http://127.0.0.1:5001", "http://127.0.0.1:5002", "http://127.0.0.1:5003"]
EMISOR = "UA-FI"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 20 * 1024 * 1024
procesos = []


# ------------------------------------------------------------------ utilidades
def red_configurada():
    return os.path.exists(RED)


def cargar_config():
    with open(RED, encoding="utf-8") as f:
        return json.load(f)


def nodo_vivo(url):
    try:
        requests.get(url, timeout=1)
        return True
    except requests.RequestException:
        return False


def encender_nodos():
    # "flask run" deja FLASK_RUN_FROM_CLI=true y con eso los nodos (que usan
    # app.run) no arrancarían; se quita para los procesos hijos.
    entorno = {k: v for k, v in os.environ.items() if not k.startswith("FLASK_")}
    for i, url in enumerate(NODOS):
        if nodo_vivo(url):
            continue
        pares = [n for n in NODOS if n != url]
        procesos.append(subprocess.Popen(
            [sys.executable, "-m", "certichain.node", "--puerto", url.rsplit(":", 1)[1],
             "--config", RED, "--nombre", f"nodo{i + 1}",
             "--archivo-cadena", os.path.join(DATOS, f"cadena_nodo{i + 1}.json"),
             "--nodos", *pares],
            cwd=BASE, env=entorno, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
    for url in NODOS:
        for _ in range(50):
            if nodo_vivo(url):
                break
            time.sleep(0.2)


def apagar_nodos():
    for p in procesos:
        p.terminate()


atexit.register(apagar_nodos)

_nodos_iniciados = False


@app.before_request
def arrancar_nodos():
    """La primera vez que alguien abre el panel se encienden los nodos."""
    global _nodos_iniciados
    if not _nodos_iniciados:
        _nodos_iniciados = True
        os.makedirs(DATOS, exist_ok=True)
        if red_configurada():
            encender_nodos()


def hash_subido(campo="archivo"):
    archivo = request.files.get(campo)
    if not archivo or not archivo.filename:
        return None, None
    return hashlib.sha256(archivo.read()).hexdigest(), archivo.filename


def firmar_con_formulario(tx):
    """Firma con cada autoridad cuya contraseña se escribió en el formulario."""
    firmantes = []
    for a in AUTORIDADES:
        pw = request.form.get(f"pw_{a}", "")
        if not pw:
            continue
        ks = cargar_keystore(os.path.join(LLAVES, f"{a}.json"))
        try:
            firmar_transaccion(tx, descifrar_llave(ks, pw))
            firmantes.append(NOMBRES[a])
        except ValueError:
            raise ValueError(f"Contraseña incorrecta de {NOMBRES[a]}")
    return firmantes


def enviar_tx(tx):
    r = requests.post(NODOS[0] + "/transacciones", json=tx, timeout=10)
    datos = r.json()
    if datos.get("aceptada"):
        return True, "Transacción aceptada y enviada a los 3 nodos. Ahora ve a Inicio y presiona Minar."
    return False, f"El nodo la rechazó: {datos.get('motivo')}"


def estado_nodos():
    filas = []
    for url in NODOS:
        try:
            info = requests.get(url, timeout=2).json()
            valida = requests.get(url + "/cadena/validar", timeout=5).json()["valida"]
            filas.append({"url": url, "vivo": True, "valida": valida, **info})
        except (requests.RequestException, ValueError):
            filas.append({"url": url, "vivo": False})
    return filas


# ------------------------------------------------------------------ plantilla
PLANTILLA = """<!doctype html><html lang="es"><head><meta charset="utf-8">
<title>CertiChain</title>
<style>
 body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f4f6f9;color:#1d2433}
 header{background:#1f3a5f;color:#fff;padding:14px 28px;display:flex;gap:22px;align-items:center;flex-wrap:wrap}
 header b{font-size:20px;margin-right:12px} header a{color:#cfe0ff;text-decoration:none;font-size:15px}
 header a:hover{color:#fff;text-decoration:underline}
 main{max-width:980px;margin:24px auto;padding:0 18px}
 .card{background:#fff;border-radius:10px;padding:20px 24px;margin-bottom:18px;box-shadow:0 1px 3px #0001}
 h2{margin-top:0;font-size:20px} label{display:block;margin:10px 0 4px;font-weight:600;font-size:14px}
 input[type=text],input[type=password],textarea,select{width:100%;padding:8px;border:1px solid #c5ccd8;border-radius:6px;font-size:14px;box-sizing:border-box}
 button{background:#1f6feb;color:#fff;border:0;border-radius:6px;padding:9px 18px;font-size:14px;cursor:pointer;margin-top:12px}
 button.gris{background:#5b6577} button.rojo{background:#c0392b}
 table{width:100%;border-collapse:collapse;font-size:14px} td,th{padding:7px;border-bottom:1px solid #e3e7ee;text-align:left}
 .ok{background:#e6f6ea;border-left:5px solid #2e9d4f;padding:12px 16px;border-radius:6px;margin-bottom:18px}
 .error{background:#fdecea;border-left:5px solid #c0392b;padding:12px 16px;border-radius:6px;margin-bottom:18px}
 .aviso{background:#fff6e0;border-left:5px solid #e0a100;padding:12px 16px;border-radius:6px;margin-bottom:18px}
 .mono{font-family:Consolas,monospace;font-size:12px;word-break:break-all}
 .firmas{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}
 .ayuda{color:#5b6577;font-size:13px} .grande{font-size:24px;font-weight:700}
 pre{background:#0f172a;color:#d6e2ff;padding:12px;border-radius:6px;overflow:auto;font-size:12px}
 .metricas{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin:10px 0}
 .hash{font-family:Consolas,monospace;font-size:15px;background:#0f172a;color:#d6e2ff;padding:10px;border-radius:6px;word-break:break-all}
 .cero{color:#4ade80;font-weight:700} .falta{color:#f87171;font-weight:700}
 .barra{background:#e3e7ee;border-radius:6px;height:14px;overflow:hidden} .barra div{background:#1f6feb;height:100%;width:0}
 button:disabled{background:#9aa5b5;cursor:wait}
 pre.diff{white-space:pre-wrap;word-break:break-all;font-size:11px}
</style>
<script>
function pintar(h, d){
  if(!h) return '&nbsp;';
  let pre = h.slice(0, d), r = '';
  for (const c of pre) r += c === '0' ? '<span class="cero">0</span>' : '<span class="falta">'+c+'</span>';
  return r + h.slice(d);
}
async function minar(i){
  document.querySelectorAll('.btn-minar').forEach(b => b.disabled = true);
  const caja = document.getElementById('mineria');
  caja.style.display = 'block'; caja.scrollIntoView({behavior:'smooth'});
  document.getElementById('m-final').innerHTML = '';
  document.getElementById('m-log').textContent = '';
  document.getElementById('m-titulo').textContent = 'Nodo ' + (i+1) + ' minando...';
  await fetch('/api/minar/' + i, {method:'POST'});
  const reloj = setInterval(async () => {
    let p;
    try { p = await (await fetch('/api/minado/' + i)).json(); } catch(e) { return; }
    if (p.error) { clearInterval(reloj); document.getElementById('m-final').innerHTML = '<div class="error">'+p.error+'</div>'; return; }
    if (!p.dificultad) return;
    const d = p.dificultad, esperados = Math.pow(16, d);
    const seg = p.minando ? (Date.now()/1000 - p.inicio) : p.segundos;
    document.getElementById('m-objetivo').textContent =
      'Bloque #' + p.indice + ' con ' + p.transacciones + ' transacción(es). Se busca un nonce que haga que el hash empiece con ' + '0'.repeat(d) + ' (dificultad ' + d + ').';
    document.getElementById('m-nonce').textContent = p.nonce.toLocaleString('es-MX');
    document.getElementById('m-vel').textContent = seg > 0 ? Math.round(p.nonce / seg).toLocaleString('es-MX') : '0';
    document.getElementById('m-tiempo').textContent = seg.toFixed(1) + ' s';
    document.getElementById('m-esperados').textContent = esperados.toLocaleString('es-MX');
    document.getElementById('m-barra').style.width = Math.min(100, 100 * p.nonce / esperados) + '%';
    document.getElementById('m-hash').innerHTML = pintar(p.hash, d);
    document.getElementById('m-log').innerHTML = (p.muestras || []).slice().reverse()
      .map(m => 'nonce ' + String(m[0]).padStart(9) + '  ' + pintar(m[1], d)).join('\\n');
    if (!p.minando && p.terminado) {
      clearInterval(reloj);
      document.getElementById('m-titulo').textContent = '¡Bloque #' + p.indice + ' minado por el nodo ' + (i+1) + '!';
      document.getElementById('m-final').innerHTML = '<div class="ok" style="margin-top:14px">Encontró el nonce <b>' +
        p.nonce.toLocaleString('es-MX') + '</b> en ' + p.segundos + ' s. El hash empieza con ' + d +
        ' ceros, así que cumple la prueba de trabajo. El bloque ya se copió a los otros nodos.<br><br>' +
        '<button onclick="location.reload()">Actualizar la tabla de nodos</button></div>';
      document.querySelectorAll('.btn-minar').forEach(b => b.disabled = false);
    }
  }, 250);
}
</script></head><body>
<header><b>CertiChain</b>
{% if configurada %}
 <a href="/">Inicio</a><a href="/emitir">Emitir</a><a href="/verificar">Verificar</a>
 <a href="/revocar">Revocar</a><a href="/cadena">Ver cadena</a><a href="/ataques">Probar ataques</a>
 <a href="/shamir">Shamir</a>
{% endif %}
</header><main>
{% if mensaje %}<div class="{{ tipo }}">{{ mensaje|safe }}</div>{% endif %}
{{ contenido|safe }}
</main></body></html>"""

FIRMAS_HTML = """<label>Firmas de las autoridades</label>
<p class="ayuda">Escribe la contraseña solo de las autoridades que van a firmar. Se necesitan 2 de 3.
Si pones solo una, verás cómo la red la rechaza.</p>
<div class="firmas">
 <div><label>Rectoría</label><input type="password" name="pw_rectoria"></div>
 <div><label>Dirección</label><input type="password" name="pw_direccion"></div>
 <div><label>Servicios Escolares</label><input type="password" name="pw_escolar"></div>
</div>"""


def pagina(contenido, mensaje=None, tipo="ok"):
    return render_template_string(PLANTILLA, contenido=contenido, mensaje=mensaje,
                                  tipo=tipo, configurada=red_configurada())


def esc(texto):
    from markupsafe import escape
    return str(escape(texto))


# ------------------------------------------------------------------ rutas
@app.route("/", methods=["GET"])
def inicio():
    if not red_configurada():
        return redirect(url_for("configurar"))
    filas = estado_nodos()
    html = """<div class="card"><h2>Estado de la red</h2>
    <p class="ayuda">Cada nodo guarda una copia completa de la cadena. Si los tres muestran el mismo
    último hash, están sincronizados.</p><table>
    <tr><th>Nodo</th><th>Bloques</th><th>Último hash</th><th>Pendientes</th><th>Cadena válida</th><th></th></tr>"""
    for i, f in enumerate(filas):
        if f["vivo"]:
            html += (f"<tr><td>{f['nodo']}<br><span class='ayuda'>{f['url']}</span></td>"
                     f"<td>{f['longitud']}</td><td class='mono'>{f['ultimo_hash'][:20]}...</td>"
                     f"<td>{f['pendientes']}</td><td>{'Sí' if f['valida'] else 'NO'}</td>"
                     f"<td><button class='btn-minar' onclick='minar({i})'>Minar aquí</button></td></tr>")
        else:
            html += f"<tr><td>{f['url']}</td><td colspan='5'>Apagado</td></tr>"
    html += """</table>
    <form method="post" action="/consenso" style="display:inline"><button class="gris">Ejecutar consenso</button></form>
    <form method="post" action="/encender" style="display:inline"><button class="gris">Encender nodos apagados</button></form>
    </div>
    <div class="card" id="mineria" style="display:none">
     <h2 id="m-titulo">Minando...</h2>
     <p class="ayuda" id="m-objetivo"></p>
     <div class="metricas">
      <div><span class="ayuda">Nonce probado</span><div class="grande" id="m-nonce">0</div></div>
      <div><span class="ayuda">Intentos por segundo</span><div class="grande" id="m-vel">0</div></div>
      <div><span class="ayuda">Tiempo</span><div class="grande" id="m-tiempo">0.0 s</div></div>
     </div>
     <label>Hash actual</label><div class="hash" id="m-hash">&nbsp;</div>
     <label>Avance contra los intentos esperados en promedio (<span id="m-esperados"></span>)</label>
     <div class="barra"><div id="m-barra"></div></div>
     <label>Últimos hashes probados (ninguno empieza con suficientes ceros)</label>
     <pre id="m-log"></pre>
     <div id="m-final"></div>
    </div>
    <div class="card"><h2>¿Qué hago primero?</h2><ol>
    <li>Ve a <b>Emitir</b>, sube un archivo (PDF, Word o lo que sea) y firma con 2 contraseñas.</li>
    <li>Regresa aquí y presiona <b>Minar aquí</b> en cualquier nodo.</li>
    <li>Ve a <b>Verificar</b> y sube el mismo archivo: debe decir AUTÉNTICA.</li>
    <li>Sube un archivo distinto o modificado: debe decir NO REGISTRADA.</li></ol></div>"""
    return pagina(html, request.args.get("m"), request.args.get("t", "ok"))


@app.route("/configurar", methods=["GET", "POST"])
def configurar():
    if red_configurada():
        return redirect(url_for("inicio"))
    error = None
    if request.method == "POST":
        pws = {a: request.form.get(f"pw_{a}", "") for a in AUTORIDADES}
        if any(len(p) < 8 for p in pws.values()):
            error = "Cada contraseña debe tener al menos 8 caracteres."
        else:
            os.makedirs(LLAVES, exist_ok=True)
            publicas = []
            for a, pw in pws.items():
                ks = cifrar_llave(generar_llave(), pw, a)
                guardar_keystore(ks, os.path.join(LLAVES, f"{a}.json"))
                publicas.append(ks["publica"])
            try:
                dificultad = min(max(int(request.form.get("dificultad", 5)), 3), 6)
            except ValueError:
                dificultad = 5
            config = {"nombre_red": "CertiChain Anáhuac", "dificultad": dificultad,
                      "genesis_timestamp": int(time.time() * 1000),
                      "emisores": {EMISOR: {"nombre": "Facultad de Ingeniería",
                                            "autoridades": publicas, "umbral": 2}}}
            with open(RED, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2, ensure_ascii=False)
            encender_nodos()
            return redirect(url_for("inicio", m="Red creada: 3 llaves cifradas y 3 nodos encendidos."))
    html = """<div class="card"><h2>Configuración inicial (solo se hace una vez)</h2>
    <p>Inventa una contraseña para cada autoridad (mínimo 8 caracteres) y <b>anótalas</b>.
    Con ellas se cifran las llaves privadas; las vas a necesitar cada vez que firmes.</p>
    <form method="post"><div class="firmas">
     <div><label>Rectoría</label><input type="password" name="pw_rectoria"></div>
     <div><label>Dirección</label><input type="password" name="pw_direccion"></div>
     <div><label>Servicios Escolares</label><input type="password" name="pw_escolar"></div>
    </div>
    <p class="ayuda">Ejemplo: Rectoria2026, Direccion2026, Escolar2026</p>
    <label>Dificultad del minado (cuántos ceros debe tener al inicio el hash)</label>
    <select name="dificultad">
     <option value="4">4 ceros: rápido (menos de 1 segundo)</option>
     <option value="5" selected>5 ceros: recomendado para la demo (unos segundos)</option>
     <option value="6">6 ceros: lento (puede tardar minutos)</option>
    </select>
    <button>Crear la red</button></form></div>"""
    return pagina(html, error, "error")


@app.post("/encender")
def encender():
    encender_nodos()
    return redirect(url_for("inicio", m="Nodos encendidos."))


@app.post("/minar/<int:i>")
def minar(i):
    try:
        b = requests.post(NODOS[i] + "/minar", timeout=120).json()["bloque"]
        m = (f"Nodo {i + 1} minó el bloque #{b['indice']} con nonce {b['nonce']} "
             f"({len(b['transacciones'])} transacciones). Ya se copió a los demás nodos.")
        return redirect(url_for("inicio", m=m))
    except (requests.RequestException, KeyError, ValueError):
        return redirect(url_for("inicio", m="No se pudo minar: el nodo está apagado.", t="error"))


resultados_minado = {}


@app.post("/api/minar/<int:i>")
def api_minar(i):
    """Arranca el minado en segundo plano para que la página pueda ir
    consultando el avance."""
    resultados_minado[i] = None

    def trabajar():
        try:
            requests.post(NODOS[i] + "/minar", timeout=3600)
            resultados_minado[i] = "ok"
        except requests.RequestException as e:
            resultados_minado[i] = f"error: {e}"
    threading.Thread(target=trabajar, daemon=True).start()
    time.sleep(0.2)
    return {"iniciado": True}


@app.get("/api/minado/<int:i>")
def api_minado(i):
    try:
        p = requests.get(NODOS[i] + "/minado", timeout=2).json()
    except (requests.RequestException, ValueError, IndexError):
        return {"error": "El nodo está apagado."}
    resultado = resultados_minado.get(i)
    if resultado and resultado.startswith("error"):
        return {"error": "No se pudo minar: " + resultado}
    p["terminado"] = resultado == "ok"
    return p


@app.post("/consenso")
def consenso():
    textos = []
    for i, url in enumerate(NODOS):
        try:
            r = requests.post(url + "/consenso", timeout=30).json()
            textos.append(f"Nodo {i + 1}: {'adoptó otra cadena' if r['reemplazada'] else 'se quedó con la suya'}")
        except (requests.RequestException, ValueError):
            textos.append(f"Nodo {i + 1}: apagado")
    return redirect(url_for("inicio", m="Consenso ejecutado. " + "; ".join(textos)))


GENERADOR_JS = """<script>
const NOMBRES_ = ['Ana','Luis','María','José','Fernanda','Diego','Valeria','Carlos','Sofía','Jorge',
  'Daniela','Ricardo','Paola','Emilio','Regina','Andrés','Camila','Santiago','Ximena','Rodrigo'];
const APELLIDOS_ = ['López','García','Hernández','Martínez','Pérez','Sánchez','Ramírez','Torres',
  'Flores','Rivera','Gómez','Díaz','Cruz','Morales','Reyes','Ortiz','Castillo','Vargas','Romero','Mendoza'];
const PROGRAMAS_ = ['Ingeniería en Sistemas','Ingeniería Industrial','Ingeniería Mecatrónica',
  'Ingeniería Civil','Ingeniería Biomédica','Ingeniería en Inteligencia de Datos','Ingeniería Química'];
const CONCEPTOS_ = ['Constancia de estudios','Constancia de servicio social','Constancia de calificaciones',
  'Constancia de inscripción','Constancia de prácticas profesionales','Constancia de terminación de estudios'];
const al = a => a[Math.floor(Math.random() * a.length)];
function generar() {
  const nombre = al(NOMBRES_) + ' ' + al(APELLIDOS_) + ' ' + al(APELLIDOS_);
  const matricula = '00' + String(Math.floor(Math.random() * 1e6)).padStart(6, '0');
  const programa = al(PROGRAMAS_), concepto = al(CONCEPTOS_);
  const semestre = 1 + Math.floor(Math.random() * 9);
  document.querySelector('[name=alumno]').value = nombre;
  document.querySelector('[name=matricula]').value = matricula;
  document.querySelector('[name=programa]').value = programa;
  document.querySelector('[name=concepto]').value = concepto;
  // El archivo de la constancia también se genera con esos datos.
  const hoy = new Date().toLocaleDateString('es-MX', {day:'numeric', month:'long', year:'numeric'});
  const folio = Math.random().toString(36).slice(2, 10).toUpperCase();
  const texto = 'UNIVERSIDAD ANÁHUAC MÉXICO\\nFACULTAD DE INGENIERÍA\\n\\n' + concepto.toUpperCase() +
    '\\n\\nSe hace constar que ' + nombre + ', con matrícula ' + matricula +
    ', está inscrito(a) en el programa de ' + programa + ', cursando el semestre ' + semestre + '.' +
    '\\n\\nSe extiende la presente a petición del interesado(a) el ' + hoy + '.\\n\\nFolio: ' + folio + '\\n';
  const nombreArchivo = 'constancia_' + matricula + '.txt';
  const archivo = new File([texto], nombreArchivo, {type: 'text/plain'});
  const dt = new DataTransfer(); dt.items.add(archivo);
  document.getElementById('archivo').files = dt.files;
  const url = URL.createObjectURL(archivo);
  const caja = document.getElementById('descarga');
  caja.style.display = 'block';
  caja.innerHTML = 'Se generó <b>' + nombreArchivo + '</b> y ya está cargado en el formulario. ' +
    '<a href="' + url + '" download="' + nombreArchivo + '">Descárgalo</a> para poder verificarlo después. ' +
    'Solo falta escribir 2 contraseñas.';
}
</script>"""


@app.route("/emitir", methods=["GET", "POST"])
def emitir():
    mensaje, tipo = None, "ok"
    if request.method == "POST":
        doc_hash, nombre = hash_subido()
        campos = {c: request.form.get(c, "").strip()
                  for c in ("alumno", "matricula", "programa", "concepto")}
        if not doc_hash:
            mensaje, tipo = "Falta subir el archivo de la constancia.", "error"
        elif not all(campos.values()):
            mensaje, tipo = "Llena todos los datos del alumno.", "error"
        else:
            tx = crear_transaccion("EMISION", EMISOR, {"doc_hash": doc_hash, **campos})
            try:
                firmantes = firmar_con_formulario(tx)
                ok, texto = enviar_tx(tx)
                mensaje = (f"<b>{esc(nombre)}</b><br>Hash: <span class='mono'>{doc_hash}</span><br>"
                           f"Firmaron: {', '.join(firmantes) or 'nadie'}<br>{esc(texto)}")
                tipo = "ok" if ok else "error"
            except ValueError as e:
                mensaje, tipo = esc(str(e)), "error"
    html = GENERADOR_JS + """<div class="card"><h2>Emitir constancia</h2>
    <button type="button" class="gris" onclick="generar()">🎲 Llenar con datos al azar</button>
    <div id="descarga" class="aviso" style="display:none;margin-top:12px"></div>
    <form method="post" enctype="multipart/form-data">
    <label>Archivo de la constancia</label><input type="file" name="archivo" id="archivo">
    <label>Nombre del alumno</label><input type="text" name="alumno" placeholder="Ana López Ruiz">
    <label>Matrícula</label><input type="text" name="matricula" placeholder="00451234">
    <label>Programa</label><input type="text" name="programa" placeholder="Ingeniería en Sistemas">
    <label>Concepto</label><input type="text" name="concepto" placeholder="Constancia de estudios">
    """ + FIRMAS_HTML + """<button>Firmar y enviar</button></form></div>"""
    return pagina(html, mensaje, tipo)


@app.route("/verificar", methods=["GET", "POST"])
def verificar():
    mensaje, tipo, detalle = None, "ok", ""
    if request.method == "POST":
        doc_hash, nombre = hash_subido()
        if not doc_hash:
            mensaje, tipo = "Sube un archivo.", "error"
        else:
            veredicto, reporte = verificar_documento(cargar_config(), doc_hash, NODOS)
            textos = {"AUTENTICA": ("AUTÉNTICA", "ok"), "REVOCADA": ("REVOCADA", "aviso"),
                      "NO_REGISTRADA": ("NO REGISTRADA (falsa o modificada)", "error"),
                      "NO_CONFIABLE": ("NO CONFIABLE", "error")}
            t, tipo = textos[veredicto]
            mensaje = f"<div class='grande'>{t}</div>{esc(nombre)}"
            detalle = "<div class='card'><h2>Detalle de la verificación</h2><table>" + "".join(
                f"<tr><td><b>{n}</b></td><td>{esc(x)}</td></tr>" for n, x in reporte) + "</table></div>"
    html = """<div class="card"><h2>Verificar constancia</h2>
    <p class="ayuda">Esto es lo que haría una empresa que recibe la constancia: sube el archivo y el
    sistema revisa firmas, prueba de Merkle, prueba de trabajo y que los 3 nodos coincidan.</p>
    <form method="post" enctype="multipart/form-data"><input type="file" name="archivo">
    <button>Verificar</button></form></div>""" + detalle
    return pagina(html, mensaje, tipo)


@app.route("/revocar", methods=["GET", "POST"])
def revocar():
    mensaje, tipo = None, "ok"
    if request.method == "POST":
        doc_hash, _ = hash_subido()
        motivo = request.form.get("motivo", "").strip()
        if not doc_hash or not motivo:
            mensaje, tipo = "Sube el archivo y escribe el motivo.", "error"
        else:
            tx = crear_transaccion("REVOCACION", EMISOR, {"doc_hash": doc_hash, "motivo": motivo})
            try:
                firmar_con_formulario(tx)
                ok, texto = enviar_tx(tx)
                mensaje, tipo = esc(texto), ("ok" if ok else "error")
            except ValueError as e:
                mensaje, tipo = esc(str(e)), "error"
    html = """<div class="card"><h2>Revocar constancia</h2>
    <p class="ayuda">En una blockchain no se borra nada: se registra una revocación, también con 2 firmas.</p>
    <form method="post" enctype="multipart/form-data">
    <label>Archivo de la constancia a revocar</label><input type="file" name="archivo">
    <label>Motivo</label><input type="text" name="motivo" placeholder="Emitida con datos incorrectos">
    """ + FIRMAS_HTML + """<button class="rojo">Revocar</button></form></div>"""
    return pagina(html, mensaje, tipo)


@app.get("/cadena")
def cadena():
    nodo = int(request.args.get("nodo", 0))
    try:
        bloques = requests.get(NODOS[nodo] + "/cadena", timeout=5).json()["cadena"]
    except (requests.RequestException, ValueError, IndexError):
        return pagina("", "Ese nodo está apagado.", "error")
    html = "<div class='card'><h2>Cadena del nodo " + str(nodo + 1) + "</h2>"
    html += " ".join(f"<a href='/cadena?nodo={i}'>Nodo {i + 1}</a>" for i in range(len(NODOS)))
    html += "</div>"
    for b in reversed(bloques):
        html += (f"<div class='card'><h2>Bloque #{b['indice']}</h2><table>"
                 f"<tr><td>Hash</td><td class='mono'>{b['hash']}</td></tr>"
                 f"<tr><td>Hash anterior</td><td class='mono'>{b['hash_anterior']}</td></tr>"
                 f"<tr><td>Raíz de Merkle</td><td class='mono'>{b['raiz_merkle']}</td></tr>"
                 f"<tr><td>Nonce</td><td>{b['nonce']}</td></tr>"
                 f"<tr><td>Minero</td><td>{esc(b['minero'])}</td></tr>"
                 f"<tr><td>Fecha</td><td>{time.strftime('%d/%m/%Y %H:%M:%S', time.localtime(b['timestamp'] / 1000))}</td></tr>"
                 "</table>")
        for tx in b["transacciones"]:
            d = tx["datos"]
            if tx["tipo"] == "EMISION":
                texto = f"EMISIÓN: {esc(d['alumno'])} ({esc(d['matricula'])}) — {esc(d['concepto'])}"
            else:
                texto = f"REVOCACIÓN — motivo: {esc(d['motivo'])}"
            html += (f"<p><b>{texto}</b><br><span class='ayuda'>{len(tx['firmas'])} firmas · "
                     f"documento</span> <span class='mono'>{d['doc_hash']}</span></p>")
        if b["indice"] == 0:
            html += "<p class='ayuda'>Bloque génesis: se crea a partir de la configuración de la red.</p>"
        html += "</div>"
    return pagina(html)


CAMPOS_ALTERABLES = {"alumno": "Nombre del alumno", "matricula": "Matrícula",
                     "programa": "Programa", "concepto": "Concepto"}


def _si_no(ok):
    return ("<span style='color:#2e9d4f;font-weight:700'>✔ coincide</span>" if ok else
            "<span style='color:#c0392b;font-weight:700'>✘ NO coincide</span>")


def _json_lado_a_lado(original, alterado):
    """Dos columnas de JSON; las líneas distintas se marcan en amarillo."""
    a = json.dumps(original, indent=2, ensure_ascii=False).splitlines()
    b = json.dumps(alterado, indent=2, ensure_ascii=False).splitlines()
    filas_a, filas_b = [], []
    for i in range(max(len(a), len(b))):
        la = a[i] if i < len(a) else ""
        lb = b[i] if i < len(b) else ""
        estilo = " style='background:#7a5d00;color:#fff'" if la != lb else ""
        filas_a.append(f"<div{estilo}>{esc(la) or '&nbsp;'}</div>")
        filas_b.append(f"<div{estilo}>{esc(lb) or '&nbsp;'}</div>")
    return ("<div style='display:grid;grid-template-columns:1fr 1fr;gap:10px'>"
            "<div style='min-width:0'><b>Bloque original (como está en la cadena)</b><pre class='diff'>"
            + "".join(filas_a) + "</pre></div>"
            "<div style='min-width:0'><b>Bloque alterado por el atacante</b><pre class='diff'>"
            + "".join(filas_b) + "</pre></div></div>"
            "<p class='ayuda'>En amarillo, las líneas que cambiaron.</p>")


def _foto_nodos(indice):
    """Hash del bloque atacado y estado de la cadena en cada nodo."""
    filas = []
    for i, url in enumerate(NODOS):
        try:
            b = requests.get(f"{url}/bloque/{indice}", timeout=5).json()
            v = requests.get(url + "/cadena/validar", timeout=5).json()
            info = requests.get(url, timeout=5).json()
            filas.append((f"Nodo {i + 1}", b.get("hash", "—"),
                          b["transacciones"][0]["datos"] if b.get("transacciones") else {},
                          info["longitud"], v["valida"]))
        except (requests.RequestException, ValueError, KeyError):
            filas.append((f"Nodo {i + 1}", "apagado", {}, "—", False))
    return filas


def _tabla_nodos(titulo, filas, campo):
    html = (f"<h3>{titulo}</h3><table><tr><th>Nodo</th><th>Hash del bloque atacado</th>"
            f"<th>{CAMPOS_ALTERABLES.get(campo, campo)} guardado</th><th>Bloques</th><th>Cadena válida</th></tr>")
    for nombre, h, datos, n, valida in filas:
        html += (f"<tr><td>{nombre}</td><td class='mono'>{esc(h)}</td><td>{esc(datos.get(campo, '—'))}</td>"
                 f"<td>{n}</td><td>{'Sí' if valida else 'NO'}</td></tr>")
    return html + "</table>"


def _peticion(metodo, url, cuerpo_resumen, respuesta):
    return (f"<pre>{metodo} {esc(url)}\n{esc(cuerpo_resumen)}\n\n"
            f"Respuesta del nodo: HTTP {respuesta.status_code}\n"
            f"{esc(json.dumps(respuesta.json(), indent=2, ensure_ascii=False))}</pre>")


def ataque_bloque(indice, campo, valor, nivel, nodo_obj):
    cadena = requests.get(NODOS[0] + "/cadena", timeout=10).json()["cadena"]
    original = {k: v for k, v in cadena[indice].items() if k != "hash"}
    alterado = copy.deepcopy(original)
    tx = alterado["transacciones"][0]
    anterior = tx["datos"][campo]
    tx["datos"][campo] = valor
    config = cargar_config()
    dificultad = config["dificultad"]
    pasos = [f"Cambió «{esc(anterior)}» por «{esc(valor)}» en el bloque #{indice}."]

    if nivel == 2:
        # Atacante "listo": recalcula todo lo que puede sin tener las llaves.
        tx["txid"] = calcular_txid(tx)
        alterado["raiz_merkle"] = merkle.raiz([hash_tx_completa(t) for t in alterado["transacciones"]])
        alterado["nonce"] = 0
        t0 = time.time()
        while not cumple_pow(hash_bloque(alterado), dificultad):
            alterado["nonce"] += 1
        pasos += ["Recalculó el txid de la transacción.",
                  "Recalculó la raíz de Merkle del bloque.",
                  f"Volvió a minar el bloque: encontró el nonce {alterado['nonce']:,} en "
                  f"{time.time() - t0:.1f} s, así que su hash vuelve a empezar con {'0' * dificultad}.",
                  "No pudo rehacer las firmas porque no tiene las llaves privadas de las autoridades."]

    # Comprobaciones recalculadas con las mismas funciones que usan los nodos.
    txid_calc = calcular_txid(tx)
    mensaje = canonical(cuerpo_firmable(tx))
    raiz_calc = merkle.raiz([hash_tx_completa(t) for t in alterado["transacciones"]])
    h_alt = hash_bloque(alterado)
    comprobaciones = [
        ("txid (hash de la transacción)", tx["txid"], txid_calc, tx["txid"] == txid_calc),
    ]
    for f in tx["firmas"]:
        quien = next((NOMBRES[a] for a in AUTORIDADES
                      if cargar_keystore(os.path.join(LLAVES, f"{a}.json"))["publica"] == f["publica"]),
                     "desconocida")
        ok = verificar_firma(f["publica"], mensaje, f["firma"])
        comprobaciones.append((f"Firma de {quien} sobre los datos actuales", f["firma"][:32] + "...",
                               "válida" if ok else "inválida", ok))
    comprobaciones.append(("Raíz de Merkle del encabezado", alterado["raiz_merkle"], raiz_calc,
                           alterado["raiz_merkle"] == raiz_calc))
    comprobaciones.append((f"Prueba de trabajo (empieza con {'0' * dificultad})", "—", h_alt,
                           cumple_pow(h_alt, dificultad)))
    if indice + 1 < len(cadena):
        sig = cadena[indice + 1]["hash_anterior"]
        comprobaciones.append((f"Enlace: hash_anterior guardado en el bloque #{indice + 1}", sig, h_alt, sig == h_alt))

    antes = _foto_nodos(indice)
    url_nodo = NODOS[nodo_obj]
    r1 = requests.post(url_nodo + "/bloques", json=alterado, timeout=30)
    cadena_falsa = [{k: v for k, v in b.items() if k != "hash"} for b in cadena]
    cadena_falsa[indice] = alterado
    r2 = requests.post(url_nodo + "/cadena/validar", json=cadena_falsa, timeout=30)
    despues = _foto_nodos(indice)

    html = "<div class='card'><h2>1. Qué hizo el atacante</h2><ol>" + "".join(
        f"<li>{p}</li>" for p in pasos) + "</ol>" + _json_lado_a_lado(original, alterado) + "</div>"
    html += ("<div class='card'><h2>2. Comprobaciones recalculadas ahora mismo</h2>"
             "<p class='ayuda'>Se calculan con las mismas funciones que usa cada nodo "
             "(<code>calcular_txid</code>, <code>verificar_firma</code>, <code>merkle.raiz</code>, "
             "<code>hash_bloque</code>). Basta con que una falle para rechazar el bloque.</p>"
             "<table><tr><th>Comprobación</th><th>Valor guardado</th><th>Valor recalculado</th><th></th></tr>")
    for nombre, guardado, calculado, ok in comprobaciones:
        html += (f"<tr><td>{nombre}</td><td class='mono'>{esc(guardado)}</td>"
                 f"<td class='mono'>{esc(calculado)}</td><td>{_si_no(ok)}</td></tr>")
    html += "</table></div>"
    html += (f"<div class='card'><h2>3. Lo que respondió el nodo {nodo_obj + 1}</h2>"
             "<p class='ayuda'>Petición HTTP real. Primero se le manda el bloque alterado como si fuera "
             "nuevo; luego se le pide que valide la cadena completa con ese bloque adentro.</p>"
             + _peticion("POST", url_nodo + "/bloques", f"(bloque #{indice} alterado)", r1)
             + ("<p class='ayuda'>Como el bloque alterado tiene otro hash, el nodo lo trató como una "
                "rama distinta, ejecutó el consenso y se quedó con su propia cadena "
                "(<code>\"reemplazada\": false</code>). No lo agregó.</p>"
                if r1.json().get("resultado") == "consenso" else "")
             + _peticion("POST", url_nodo + "/cadena/validar",
                         f"(cadena de {len(cadena_falsa)} bloques con el #{indice} alterado)", r2)
             + "</div>")
    html += ("<div class='card'><h2>4. Estado de los 3 nodos antes y después</h2>"
             "<p class='ayuda'>Datos pedidos a cada nodo por HTTP. Si el ataque hubiera funcionado, "
             "cambiaría el hash o el dato guardado.</p>"
             + _tabla_nodos("Antes del ataque", antes, campo)
             + _tabla_nodos("Después del ataque", despues, campo) + "</div>")
    rechazado = not r2.json().get("valida") and all(a[1] == d[1] for a, d in zip(antes, despues))
    return html, rechazado


def ataque_una_firma(pw, nodo_obj):
    ks = cargar_keystore(os.path.join(LLAVES, "rectoria.json"))
    priv = descifrar_llave(ks, pw)
    tx = crear_transaccion("EMISION", EMISOR, {
        "doc_hash": hashlib.sha256(f"falsa-{time.time()}".encode()).hexdigest(),
        "alumno": "Constancia falsa", "matricula": "99999999", "programa": "Ninguno",
        "concepto": "Intento con una sola firma"})
    firmar_transaccion(tx, priv)
    config = cargar_config()
    emisor = config["emisores"][EMISOR]
    mensaje = canonical(cuerpo_firmable(tx))
    validas = {f["publica"] for f in tx["firmas"] if verificar_firma(f["publica"], mensaje, f["firma"])}
    antes = [requests.get(u, timeout=5).json()["pendientes"] for u in NODOS]
    url_nodo = NODOS[nodo_obj]
    r = requests.post(url_nodo + "/transacciones", json=tx, timeout=10)
    despues = [requests.get(u, timeout=5).json()["pendientes"] for u in NODOS]

    html = ("<div class='card'><h2>1. Transacción que se intentó emitir</h2>"
            "<p class='ayuda'>Firmada solo por Rectoría.</p><pre class='diff'>"
            + esc(json.dumps(tx, indent=2, ensure_ascii=False)) + "</pre></div>")
    html += ("<div class='card'><h2>2. Comprobación de la multifirma</h2><table>"
             f"<tr><td>Firmas incluidas</td><td>{len(tx['firmas'])}</td></tr>"
             f"<tr><td>Firmas válidas de llaves autorizadas</td><td>{len(validas)}</td></tr>"
             f"<tr><td>Umbral requerido por la red (red.json)</td><td>{emisor['umbral']} de "
             f"{len(emisor['autoridades'])}</td></tr>"
             "<tr><td>¿Alcanza?</td><td>" + ("<span style='color:#2e9d4f;font-weight:700'>✔ Sí</span>"
             if len(validas) >= emisor['umbral'] else
             "<span style='color:#c0392b;font-weight:700'>✘ No alcanza</span>") + "</td></tr></table></div>")
    html += (f"<div class='card'><h2>3. Lo que respondió el nodo {nodo_obj + 1}</h2>"
             + _peticion("POST", url_nodo + "/transacciones", "(transacción con 1 firma)", r) + "</div>")
    html += ("<div class='card'><h2>4. Transacciones pendientes en cada nodo</h2><table>"
             "<tr><th></th>" + "".join(f"<th>Nodo {i + 1}</th>" for i in range(len(NODOS))) + "</tr>"
             "<tr><td>Antes</td>" + "".join(f"<td>{n}</td>" for n in antes) + "</tr>"
             "<tr><td>Después</td>" + "".join(f"<td>{n}</td>" for n in despues) + "</tr></table>"
             "<p class='ayuda'>Si la hubiera aceptado, el número subiría en los tres nodos.</p></div>")
    return html, r.status_code == 400


@app.route("/ataques", methods=["GET", "POST"])
def ataques():
    try:
        cadena = requests.get(NODOS[0] + "/cadena", timeout=5).json()["cadena"]
    except (requests.RequestException, ValueError):
        return pagina("", "Los nodos están apagados.", "error")
    con_emision = [b for b in cadena if b["transacciones"] and b["transacciones"][0]["tipo"] == "EMISION"]
    resultado, mensaje, tipo = "", None, "ok"

    if request.method == "POST":
        nodo_obj = int(request.form.get("nodo", 1))
        try:
            if request.form.get("accion") == "bloque":
                campo = request.form.get("campo")
                valor = request.form.get("valor", "").strip()
                if campo not in CAMPOS_ALTERABLES or not valor:
                    raise ValueError("Elige el dato a cambiar y escribe el valor nuevo.")
                resultado, rechazado = ataque_bloque(int(request.form["bloque"]), campo, valor,
                                                     int(request.form.get("nivel", 1)), nodo_obj)
            else:
                resultado, rechazado = ataque_una_firma(request.form.get("pw", ""), nodo_obj)
            mensaje = ("<b>Ataque rechazado.</b> Abajo está la evidencia." if rechazado else
                       "<b>¡Atención! El ataque NO fue rechazado.</b>")
            tipo = "ok" if rechazado else "error"
        except ValueError as e:
            mensaje, tipo = esc(str(e)), "error"
        except requests.RequestException:
            mensaje, tipo = "Algún nodo está apagado.", "error"

    opciones_nodo = "".join(f"<option value='{i}' {'selected' if i == 1 else ''}>Nodo {i + 1}</option>"
                            for i in range(len(NODOS)))
    if con_emision:
        opciones_bloque = "".join(
            f"<option value='{b['indice']}'>Bloque #{b['indice']}: "
            f"{esc(b['transacciones'][0]['datos']['alumno'])}</option>" for b in con_emision)
        opciones_campo = "".join(f"<option value='{k}'>{v}</option>" for k, v in CAMPOS_ALTERABLES.items())
        form_bloque = f"""<form method="post"><input type="hidden" name="accion" value="bloque">
        <label>Bloque a alterar</label><select name="bloque">{opciones_bloque}</select>
        <label>Dato a cambiar</label><select name="campo">{opciones_campo}</select>
        <label>Valor nuevo</label><input type="text" name="valor" placeholder="Ej. Medicina, o Alumno Falso">
        <label>Tipo de atacante</label>
        <select name="nivel">
         <option value="1">Básico: solo cambia el dato</option>
         <option value="2">Avanzado: cambia el dato, recalcula los hashes y vuelve a minar el bloque</option>
        </select>
        <label>Mandárselo al</label><select name="nodo">{opciones_nodo}</select>
        <button class="rojo">Atacar</button></form>"""
    else:
        form_bloque = "<div class='aviso'>Primero emite y mina al menos una constancia.</div>"

    html = resultado + f"""<div class="card"><h2>Alterar un bloque ya minado</h2>
    <p class="ayuda">Toma un bloque real de la cadena, le cambia el dato que elijas y se lo manda a un
    nodo. Después se muestra cada comprobación, la respuesta real del nodo y el estado de los 3 nodos.</p>
    {form_bloque}</div>
    <div class="card"><h2>Emitir con una sola firma</h2>
    <p class="ayuda">Crea una constancia falsa firmada solo por Rectoría. La red exige 2 de 3.</p>
    <form method="post"><input type="hidden" name="accion" value="una_firma">
    <label>Contraseña de Rectoría</label><input type="password" name="pw">
    <label>Mandársela al</label><select name="nodo">{opciones_nodo}</select>
    <button class="rojo">Intentar</button></form></div>"""
    return pagina(html, mensaje, tipo)


def _num(n, digitos=24):
    """Número largo recortado: inicio…fin (N dígitos)."""
    t = str(n)
    if len(t) <= 2 * digitos:
        return t
    return f"{t[:digitos]}…{t[-digitos:]} <span class='ayuda'>({len(t)} dígitos)</span>"


def _secreto_legible(valor: int, modo: str):
    """Cómo se muestra un secreto (o un resultado equivocado)."""
    if modo == "llave":
        return f"{valor:064x}"   # 32 bytes = 64 caracteres hexadecimales
    crudo = valor.to_bytes(max(1, (valor.bit_length() + 7) // 8), "big")
    return crudo.decode("utf-8", errors="replace")


def _comparar(a: str, b: str):
    """Pinta b carácter por carácter: verde si coincide con a, rojo si no."""
    salida = []
    for i, c in enumerate(b):
        ok = i < len(a) and a[i] == c
        color = "#4ade80" if ok else "#f87171"
        salida.append(f"<span style='color:{color}'>{esc(c)}</span>")
    return "".join(salida)


@app.route("/shamir", methods=["GET", "POST"])
def shamir_pagina():
    mensaje, tipo, resultado = None, "ok", ""
    ruta = os.path.join(LLAVES, "rectoria.json")
    f = request.form
    try:
        if request.method == "POST" and f.get("accion") == "dividir":
            modo = f.get("modo", "texto")
            if modo == "texto":
                texto = f.get("secreto", "")
                if not texto or len(texto.encode("utf-8")) > 60:
                    raise ValueError("Escribe un secreto de 1 a 60 caracteres.")
                secreto = texto.encode("utf-8")
                original = texto
            else:
                priv = descifrar_llave(cargar_keystore(ruta), f.get("pw", ""))
                secreto = privada_a_bytes(priv)
                original = secreto.hex()
            coefs, partes = shamir.polinomio_y_partes(secreto, 5, 3)
            filas = "".join(
                f"<tr><td><input type='checkbox' name='usar' value='{x}' {'checked' if x in (1, 3, 5) else ''}>"
                f"<input type='hidden' name='parte_{x}' value='{shamir.parte_a_texto((x, y))}'></td>"
                f"<td><b>Parte {x}</b></td><td>x = {x}</td><td class='mono'>y = f({x}) = {_num(y)}</td></tr>"
                for x, y in partes)
            resultado = f"""<div class="card"><h2>1. Secreto original</h2>
            <pre style="font-size:16px;white-space:pre-wrap;word-break:break-all">{esc(original)}</pre>
            {"<p class='aviso'>Es la llave privada de Rectoría en hexadecimal. Se muestra solo en esta "
             "pantalla para la demostración; en disco sigue cifrada.</p>" if modo == "llave" else ""}
            <p class="ayuda">Como número entero (así entra al polinomio):</p>
            <div class="mono">s = {_num(coefs[0], 40)}</div></div>
            <div class="card"><h2>2. Polinomio aleatorio de grado 2</h2>
            <p>f(x) = s + a₁·x + a₂·x² &nbsp; (mod p), con p = 2<sup>521</sup> − 1</p>
            <table><tr><td>s (el secreto)</td><td class="mono">{_num(coefs[0])}</td></tr>
            <tr><td>a₁ (al azar)</td><td class="mono">{_num(coefs[1])}</td></tr>
            <tr><td>a₂ (al azar)</td><td class="mono">{_num(coefs[2])}</td></tr></table>
            <p class="ayuda">Cada vez que divides, a₁ y a₂ cambian; por eso las partes salen distintas
            aunque el secreto sea el mismo.</p></div>
            <div class="card"><h2>3. Las 5 partes (puntos de la parábola)</h2>
            <p class="ayuda">Cada parte se entregaría a una persona distinta. Marca cuáles se juntan
            para reconstruir. Prueba con 3 y luego con 2.</p>
            <form method="post"><input type="hidden" name="accion" value="reconstruir">
            <input type="hidden" name="modo" value="{modo}">
            <input type="hidden" name="original" value="{esc(original)}">
            <table>{filas}</table><button>Reconstruir con las partes marcadas</button></form></div>"""
            mensaje = "Secreto dividido en 5 partes; se necesitan 3."

        elif request.method == "POST" and f.get("accion") == "reconstruir":
            modo, original = f.get("modo", "texto"), f.get("original", "")
            usadas = [shamir.texto_a_parte(f[f"parte_{x}"]) for x in f.getlist("usar")]
            if len(usadas) < 2:
                raise ValueError("Marca al menos 2 partes.")
            xs = [x for x, _ in usadas]
            pesos = shamir.coeficientes_lagrange(xs)
            valor = shamir.interpolar_en_cero(usadas)
            recuperado = _secreto_legible(valor, modo)
            coincide = recuperado == original
            filas = "".join(
                f"<tr><td>Parte {x}</td><td class='mono'>{_num(y, 14)}</td>"
                f"<td class='mono'>{_num(w, 14)}</td></tr>" for (x, y), w in zip(usadas, pesos))
            resultado = f"""<div class="card"><h2>1. Partes usadas: {', '.join(map(str, xs))}</h2>
            <p>s = f(0) = Σ yᵢ · Lᵢ(0) &nbsp; (mod p)</p>
            <table><tr><th>Parte</th><th>yᵢ</th><th>Peso de Lagrange Lᵢ(0)</th></tr>{filas}</table>
            <p class="ayuda">Número obtenido: <span class="mono">{_num(valor, 40)}</span></p></div>
            <div class="card"><h2>2. Original contra recuperado</h2>
            <label>Original</label><pre style="font-size:15px">{esc(original)}</pre>
            <label>Recuperado (verde = carácter igual, rojo = distinto)</label>
            <pre style="font-size:15px;white-space:pre-wrap;word-break:break-all">{_comparar(original, recuperado)}</pre>
            <div class="grande" style="color:{'#2e9d4f' if coincide else '#c0392b'}">
            {'✔ Son idénticos' if coincide else '✘ No coinciden'}</div>
            <p class="ayuda">{'Con 3 partes hay una sola parábola posible, y su valor en x = 0 es el secreto.'
                              if coincide else
                              'Con ' + str(len(xs)) + ' partes no se puede: por 2 puntos pasan infinitas '
                              'parábolas, y la recta que se calcula da un valor en x = 0 que no tiene nada '
                              'que ver con el secreto.'}</p></div>"""
            if modo == "llave":
                ks = cargar_keystore(ruta)
                html_llave = "<div class='card'><h2>3. Prueba con la llave de Rectoría</h2><table>"
                try:
                    if len(recuperado) != 64:
                        raise ValueError("no cabe en 32 bytes")
                    priv = privada_desde_bytes(bytes.fromhex(recuperado))
                    pub = publica_hex(priv)
                    msg = f"Prueba de Shamir {time.time()}".encode()
                    firma_ok = verificar_firma(ks["publica"], msg, firmar(priv, msg))
                except ValueError:
                    pub, firma_ok = "(no es una llave válida)", False
                html_llave += (f"<tr><td>Llave pública registrada en la red</td><td class='mono'>{ks['publica']}</td></tr>"
                               f"<tr><td>Llave pública derivada de la llave recuperada</td><td class='mono'>{pub}</td></tr>"
                               f"<tr><td>¿Son la misma?</td><td>{'✔ Sí' if pub == ks['publica'] else '✘ No'}</td></tr>"
                               f"<tr><td>Se firmó un mensaje con la llave recuperada y se verificó con la "
                               f"pública de Rectoría</td><td>{'✔ firma válida' if firma_ok else '✘ firma inválida'}</td></tr>"
                               "</table></div>")
                resultado += html_llave
            mensaje = ("Reconstrucción correcta." if coincide else
                       f"Con {len(xs)} partes el resultado es otro número: el secreto no se recupera.")
            tipo = "ok" if coincide else "aviso"
    except ValueError as e:
        mensaje, tipo, resultado = esc(str(e)), "error", ""

    html = resultado + """<div class="card"><h2>Compartición de secretos de Shamir (3 de 5)</h2>
    <p class="ayuda">El secreto se divide en 5 partes; cualquier combinación de 3 lo recupera y con 2 no se
    obtiene nada. En el proyecto se usa para respaldar la llave privada de Rectoría.</p>
    <form method="post"><input type="hidden" name="accion" value="dividir">
    <label><input type="radio" name="modo" value="texto" checked> Un texto secreto que tú escribas</label>
    <input type="text" name="secreto" maxlength="60" placeholder="Ej. MiContraseñaSecreta2026">
    <label style="margin-top:16px"><input type="radio" name="modo" value="llave"> La llave privada de Rectoría
    (escribe su contraseña para descifrarla)</label>
    <input type="password" name="pw">
    <button>Dividir en 5 partes</button></form></div>"""
    return pagina(html, mensaje, tipo)


if __name__ == "__main__":
    os.makedirs(DATOS, exist_ok=True)
    if red_configurada():
        print("Encendiendo los 3 nodos...")
        encender_nodos()
    print("\n  Panel listo en http://127.0.0.1:8000  (no cierres esta ventana)\n")
    threading.Timer(1.5, lambda: webbrowser.open("http://127.0.0.1:8000")).start()
    app.run(host="127.0.0.1", port=8000, debug=False)
