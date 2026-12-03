# CertiChain

Registro y verificación de constancias académicas sobre una blockchain propia.

Proyecto final de la materia Blockchain — Facultad de Ingeniería, Universidad Anáhuac México.
Equipo: José Manuel Herrera Sánchez y Alan Placeres Rosette.

## ¿Qué problema resuelve?

Las constancias de estudios, de servicio social o de calificaciones se falsifican con facilidad
porque son un PDF o una hoja impresa. Quien las recibe (una empresa, otra universidad) tiene que
llamar o escribir a servicios escolares para confirmar que son reales.

CertiChain guarda en una cadena de bloques distribuida la huella (SHA-256) de cada constancia, firmada
por al menos dos autoridades de la facultad. Cualquiera puede comprobar en segundos si el archivo que
tiene es auténtico, si fue alterado o si la constancia fue revocada.

## Cómo cumple la rúbrica

| Criterio | Dónde está |
|---|---|
| Técnica adicional: **multifirma 2 de 3** | `blockchain.py` → `_validar_multifirma` |
| Técnica adicional extra: **Shamir 3 de 5** para respaldar llaves | `shamir.py`, comandos `dividir-llave` / `recuperar-llave` |
| Verificación de firmas, hashes e integridad | `validar_transaccion`, `validar_bloque`, `validar_cadena` |
| Llave privada protegida | `crypto_utils.py`: scrypt + AES-256-GCM, nunca en texto plano |
| Consenso | Prueba de trabajo + regla de la cadena con más trabajo (`reemplazar_cadena`) |
| Distribución | `node.py`: nodos Flask que difunden transacciones/bloques y se sincronizan |
| Agregado particular | Verificador ligero con pruebas de Merkle (`cliente.py`) y revocación de constancias |

## Cómo ejecutarlo (panel web en Flask)

Requiere Python 3.10 o superior. Abre una terminal dentro de la carpeta `certichain`:

```bash
python -m venv venv
venv\Scripts\activate          # Windows  (Mac/Linux: source venv/bin/activate)
pip install -r requirements.txt
flask run
```

Abre en el navegador **http://127.0.0.1:5000**. La primera pantalla pide inventar 3 contraseñas
(una por autoridad); después todo se hace con botones: Emitir, Minar, Verificar, Revocar,
Ver cadena, Probar ataques y Shamir. La cadena se guarda en `datos/`; bórrala para empezar de cero.

Las siguientes veces solo necesitas `venv\Scripts\activate` y `flask run`.

## Instalación manual

Requiere Python 3.10 o superior.

```bash
git clone <url-del-repositorio>
cd certichain
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux / macOS:
source venv/bin/activate
pip install -r requirements.txt
```

## Demostración rápida (todo automático)

```bash
python demo.py
```

Levanta 4 nodos en los puertos 5001–5004 y recorre el caso completo: llaves cifradas, emisión con
multifirma, minado, replicación, verificación, rechazo de datos alterados, conflicto de cadenas,
revocación y Shamir. Tarda unos segundos.

## Pruebas automáticas

```bash
python -m pytest -v
```

## Uso manual paso a paso

Abre varias terminales (todas con el entorno virtual activado).

**1. Crear las llaves de las tres autoridades** (pide contraseña; mínimo 8 caracteres):

```bash
python cli.py generar-llave --nombre rectoria  --salida llaves/rectoria.json
python cli.py generar-llave --nombre direccion --salida llaves/direccion.json
python cli.py generar-llave --nombre escolar   --salida llaves/escolar.json
```

**2. Crear la configuración de la red** (todos los nodos deben usar el mismo `red.json`):

```bash
python cli.py crear-red --autoridades llaves/rectoria.json llaves/direccion.json llaves/escolar.json --umbral 2 --salida red.json
```

**3. Levantar los nodos** (una terminal por nodo):

```bash
python -m certichain.node --puerto 5001 --config red.json --nodos http://127.0.0.1:5002 http://127.0.0.1:5003
python -m certichain.node --puerto 5002 --config red.json --nodos http://127.0.0.1:5001 http://127.0.0.1:5003
python -m certichain.node --puerto 5003 --config red.json --nodos http://127.0.0.1:5001 http://127.0.0.1:5002
```

Para usar varias computadoras de la misma red, arranca cada nodo con `--host 0.0.0.0` y usa la IP de
cada máquina en `--nodos` (por ejemplo `http://192.168.1.20:5001`).

**4. Emitir una constancia** (firman dos autoridades):

```bash
python cli.py emitir --archivo constancia.pdf --alumno "Ana López" --matricula 00451234 --programa "Ingeniería en Sistemas" --concepto "Constancia de estudios" --firmantes llaves/rectoria.json llaves/escolar.json --nodo http://127.0.0.1:5001
```

**5. Minar el bloque** (en cualquier nodo):

```bash
python cli.py minar --nodo http://127.0.0.1:5002
```

**6. Verificar un archivo:**

```bash
python cli.py verificar --archivo constancia.pdf --config red.json --nodos http://127.0.0.1:5001 http://127.0.0.1:5002 http://127.0.0.1:5003
```

**7. Revocar una constancia:**

```bash
python cli.py revocar --archivo constancia.pdf --motivo "Emitida con datos incorrectos" --firmantes llaves/direccion.json llaves/rectoria.json
```

**8. Respaldar y recuperar una llave con Shamir:**

```bash
python cli.py dividir-llave --keystore llaves/rectoria.json --partes 5 --umbral 3 --salida-dir partes
python cli.py recuperar-llave --partes partes/parte_1.txt partes/parte_3.txt partes/parte_5.txt --publica <llave_publica_hex> --salida llaves/rectoria_nueva.json
```

## API de cada nodo

| Método | Ruta | Descripción |
|---|---|---|
| GET | `/` | Resumen del nodo |
| GET | `/cadena` | Cadena completa |
| GET | `/cadena/validar` | Revalida toda la cadena |
| GET | `/bloque/<i>` | Un bloque con su hash |
| POST | `/transacciones` | Recibe una transacción firmada |
| GET | `/transacciones/pendientes` | Mempool |
| POST | `/minar` | Mina un bloque con las pendientes |
| POST | `/bloques` | Recibe un bloque de otro nodo |
| POST | `/nodos/registrar` | Agrega nodos pares `{"nodos": [...]}` |
| POST | `/consenso` | Compara con los pares y adopta la cadena con más trabajo |
| GET | `/verificar/<sha256>` | Evidencia (tx + prueba de Merkle + encabezado) |

## Estructura

```
certichain/
├── certichain/
│   ├── crypto_utils.py   hashes, firmas Ed25519, keystore cifrado
│   ├── shamir.py         compartición de secretos
│   ├── merkle.py         árbol y pruebas de Merkle
│   ├── blockchain.py     transacciones, bloques, validación, PoW, consenso
│   ├── node.py           servidor del nodo (Flask)
│   └── cliente.py        verificador ligero
├── tests/                pruebas con pytest
├── cli.py                línea de comandos
├── demo.py               demostración completa
└── requirements.txt
```

## Limitaciones conocidas

- La red es permisionada: los emisores y sus autoridades se definen en `red.json`.
- La dificultad del PoW se elige al crear la red (4, 5 o 6 ceros) y queda fija; el panel muestra el minado en vivo.
- La comunicación entre nodos es HTTP sin TLS; en producción iría sobre HTTPS.
- La blockchain no guarda el PDF, solo su hash: el alumno conserva su archivo.
