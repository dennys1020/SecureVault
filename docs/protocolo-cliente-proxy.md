# Protocolo cliente ↔ proxy (SecureVault)

Responsable: B. Estado: **propuesta para revisar con A y C** (sábado 5 de diciembre).

Este documento fija lo que A necesita para programar el cliente de red del cliente JavaFX y lo que B implementa en el proxy (`SecureVault-Consola`). El tramo proxy ↔ servidor ya está definido por C en `securevault.core.red.CanalSeguroProxy` y no cambia.

## 1. Topología

```
Cliente JavaFX  ──CLI1 (RSA-OAEP + AES-GCM)──▶  Proxy :8443  ──SV1 (PSK, AES-GCM + HMAC)──▶  Servidor :9443  ──JDBC──▶  MySQL
```

- El cliente solo conoce la IP y el puerto del proxy y la **llave pública RSA del proxy** (fijada en el cliente, no se descarga por la red).
- El servidor solo acepta sockets desde `SV_IP_PROXY`; el cliente nunca se conecta a él ni a MySQL.

## 2. Llaves

| Llave | Quién la genera | Dónde vive |
|---|---|---|
| Par RSA del proxy (3072 bits) | B, una vez | Privada: keystore PKCS12 del proxy, fuera del repo. Pública: archivo `proxy-publica.pem` que se copia al cliente. |
| Llave de sesión AES-256 | El cliente, **una nueva por petición** | Solo en memoria (`byte[]`), se borra con `Arrays.fill` al leer la respuesta. |
| PSK proxy ↔ servidor | Ya definida por C | Variable de entorno `SV_PSK` en proxy y servidor. |

## 3. Petición cliente → proxy

Una línea ASCII terminada en `\n`:

```
CLI1|marcaTiempoMs|nonceB64|llaveEnvueltaB64|cuerpoB64
```

| Campo | Contenido |
|---|---|
| `CLI1` | Versión del protocolo. |
| `marcaTiempoMs` | `System.currentTimeMillis()` del cliente. |
| `nonceB64` | 16 bytes aleatorios (`SecureRandom`) en Base64 (24 caracteres, termina en `==`). |
| `llaveEnvueltaB64` | Llave de sesión AES-256 cifrada con la llave pública del proxy. |
| `cuerpoB64` | El `Mensaje` de aplicación cifrado con la llave de sesión. |

Cifrado de la llave de sesión (los parámetros OAEP se fijan explícitamente para que cliente y proxy usen SHA-256 también en MGF1):

```java
Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
rsa.init(Cipher.ENCRYPT_MODE, llavePublicaProxy,
        new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
```

Cifrado del cuerpo, con el mismo formato que `Cripto.cifrarAesGcm` de Core (IV de 12 bytes al inicio, etiqueta de 128 bits):

```
encabezado = "CLI1|marcaTiempoMs|nonceB64|llaveEnvueltaB64"
cuerpo     = AES-256/GCM(llaveSesion, Mensaje.codificar(), AAD = encabezado)
```

Al usar el encabezado como AAD, alterar cualquier bit de la marca de tiempo, el nonce o la llave envuelta invalida la etiqueta GCM.

## 4. Respuesta proxy → cliente

```
CLI1R|marcaTiempoMs|cuerpoB64
cuerpo = AES-256/GCM(llaveSesion, Mensaje de respuesta, AAD = "CLI1R|marcaTiempoMs|" + nonceB64 de la petición)
```

La respuesta usa la misma llave de sesión de la petición y queda ligada a su nonce, así que una respuesta capturada no se puede reenviar como respuesta de otra petición.

## 5. Lo que valida el proxy, en este orden

1. **Rate limiting por IP** antes de leer nada (token bucket) y máximo de conexiones simultáneas por IP.
2. **Tamaño máximo de trama: 1 MiB.** Alcanza para el documento de respaldo más grande que acepta Core (512 KB, que tras dos codificaciones Base64 queda en ~940 KB) y está por debajo del tope de 2 MB del servidor.
3. Formato: 5 campos, versión `CLI1`, nonce con el patrón de Core.
4. Marca de tiempo dentro de ±30 s del reloj del proxy.
5. Nonce no repetido en la ventana (replay), con el mismo `RegistroNonces` de Core.
6. Descifrado RSA-OAEP de la llave de sesión y descifrado AES-GCM del cuerpo.
7. **Sobrescribe el campo `ipCliente`** con la IP real del socket. Nunca se usa el valor que mande el cliente, porque el servidor lo registra en la bitácora.
8. Sella el mensaje con `CanalSeguroProxy.sellar` y lo reenvía al servidor; abre la respuesta con `CanalSeguroProxy.abrir` y la cifra de regreso con la llave de sesión.

Si falla cualquier paso del 1 al 6, el proxy **cierra la conexión sin responder** y escribe el motivo solo en su consola. El cliente debe mostrar un mensaje genérico ("No fue posible comunicarse con el servidor").

La conexión cliente ↔ proxy puede ser persistente (varias tramas por socket, como hace Core); cada trama lleva su propia llave de sesión y su propio nonce. Inactividad máxima: 60 s, igual que Core.

## 6. Contenido del `Mensaje` (definido por Core)

Formato `clave=Base64(valor)` separado por `&` (clase `Mensaje`). Toda petición lleva `accion`; todas salvo `LOGIN` llevan `token`. Las respuestas traen `estado` = `OK` o `ERROR` (+ `mensaje`).

| `accion` | Rol | Campos de la petición | Campos de la respuesta |
|---|---|---|---|
| `LOGIN` | todos | `usuario`, `contrasena`, `pin` | `token`, `rol`, `expira`, `llaveRegistrada` |
| `REGISTRAR_LLAVE` | todos | `llavePublica` | — |
| `LOGOUT` | todos | — | — |
| `CREAR_ORDEN` | Operador | `monto`, `beneficiario`, `descripcion`, `documento` (bytes), `marcaTiempo`, `firma` | `idOrden` |
| `LISTAR_MIS_ORDENES` | Operador | — | `total` + `orden.N.id`, `.solicitante`, `.monto`, `.beneficiario`, `.descripcion`, `.estado`, `.autorizador`, `.fechaCreacion`, `.fechaDecision` |
| `LISTAR_PENDIENTES` | Autorizador | — | igual que `LISTAR_MIS_ORDENES` |
| `OBTENER_ORDEN` | Autorizador | `idOrden` | `id`, `solicitante`, `monto`, `beneficiario`, `descripcion`, `hashDocumento`, `marcaTiempo`, `firma`, `llavePublicaSolicitante`, `estadoOrden`, `fechaCreacion`, `firmaValida` |
| `DECIDIR_ORDEN` | Autorizador | `idOrden`, `decision`, `marcaTiempo`, `firma`, `pin` | `idOrden`, `estadoOrden` |
| `LISTAR_BITACORA` | Auditor | `limite` (opcional, 1 a 500) | `total` + `registro.N.id`, `.fecha`, `.usuario`, `.accion`, `.resultado`, `.detalle`, `.ip`, `.hashAnterior`, `.hashActual` |
| `AUDITAR_BITACORA` | Auditor | — | `integra`, `registrosRevisados`, `motivo` (+ `idRuptura`, `alerta`) |

Los textos que firma el cliente están en el README (`SV-ORDEN|v1|…` y `SV-DECISION|v1|…`). La contraseña y el PIN se ponen con `ponerBytes` a partir de un `char[]` y el mensaje se limpia con `limpiar()` después de enviarlo.

## 7. Variables de entorno del proxy

| Variable | Valor |
|---|---|
| `SV_PROXY_HOST`, `SV_PROXY_PUERTO` | Dónde escucha el proxy (por defecto `0.0.0.0` y `8443`). |
| `SV_SERVIDOR_HOST`, `SV_SERVIDOR_PUERTO` | Servidor central (por defecto `127.0.0.1` y `9443`). |
| `SV_ACCESS_KEY_ID`, `SV_PSK` | Las mismas que el servidor. |
| `SV_PROXY_KEYSTORE`, `SV_PROXY_KEYSTORE_CONTRASENA` | Ruta del keystore PKCS12 con la llave privada RSA y su contraseña. |
| `SV_PROXY_PETICIONES_POR_SEGUNDO`, `SV_PROXY_CONEXIONES_POR_IP` | Límites de rate limiting (opcionales). |

## 8. Módulo común (propuesta)

Para no duplicar código entre Core, Consola y Cliente:

- Crear `SecureVault-Comun/` con el paquete `securevault.comun`.
- **Mover** ahí (no copiar) desde Core: `Cripto`, `Mensaje`, `CanalSeguroProxy`, `RegistroNonces`, `ExcepcionSeguridad` y `ExcepcionValidacion`, y actualizar los `import` de Core.
- Agregar las clases nuevas de B: `CifradoHibrido` (RSA-OAEP + AES-GCM) y `CanalCliente` (armar y abrir tramas `CLI1` / `CLI1R`).
- Core, Consola y Cliente compilan incluyendo las fuentes de `SecureVault-Comun/src`.

Como esto cambia `import` en el código de C, se hace el domingo **después de que C lo apruebe** y sin que nadie más esté editando esas clases al mismo tiempo.
