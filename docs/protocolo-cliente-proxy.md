# Protocolo cliente ↔ proxy (SecureVault)

Responsable: B. Estado: **v3** (15 de diciembre). Cambios de la v3: el saludo propio `CERT1` se reemplazó por **TLS 1.2 real** (`SSLServerSocket` en el proxy y `SSLSocket` en el cliente) y el certificado del proxy se emite ahora con los usos que exige TLS. Cambios de la v2: certificado del proxy firmado por una CA propia, lista blanca de acciones, timeouts y circuit breaker, y manejo de secretos del proxy.

Este documento fija lo que A necesita para programar el cliente de red del cliente JavaFX y lo que B implementa en el proxy (`SecureVault-Consola`). El tramo proxy ↔ servidor ya está definido por C en `securevault.comun.CanalSeguroProxy` y no cambia.

## 1. Topología

```
Cliente JavaFX  ──TLS 1.2 + CLI1 (RSA-OAEP + AES-GCM)──▶  Proxy :8443  ──SV1 (PSK, AES-GCM + HMAC)──▶  Servidor :9443  ──JDBC──▶  MySQL
```

- El cliente solo conoce la IP y el puerto del proxy y el **certificado de la CA de SecureVault** (`ca.cer`), que trae incluido.
- El servidor solo acepta sockets desde `SV_IP_PROXY`; el cliente nunca se conecta a él ni a MySQL.
- El proxy actúa como **reverse proxy**: oculta la IP y el puerto reales del servidor y de MySQL, y solo reenvía al servidor configurado en sus variables de entorno. Ningún campo de la petición puede cambiar el destino, lo que evita que el proxy se use para alcanzar otros equipos internos (SSRF).

## 2. Llaves y certificados

| Elemento | Quién lo genera | Dónde vive |
|---|---|---|
| CA de SecureVault (RSA 3072, `CN=SecureVault CA`) | B, una vez | Llave privada: `ca.p12`, **fuera del repo y fuera de la máquina del proxy**. Certificado público: `ca.cer`, va incluido en el cliente. |
| Par RSA del proxy (3072 bits) + certificado firmado por la CA (`CN=securevault-proxy`, usos `digitalSignature` + `keyEncipherment`, uso extendido `serverAuth`, 365 días) | B, una vez | `proxy.p12` (llave privada + cadena), fuera del repo; su contraseña en una variable de entorno. |
| Llave de sesión AES-256 | El cliente, **una nueva por petición** | Solo en memoria (`byte[]`), se borra con `Arrays.fill` al leer la respuesta. |
| PSK proxy ↔ servidor | Ya definida por C | Variable de entorno `SV_PSK` en proxy y servidor. |

No se usa una CA pública porque el sistema es interno. El certificado de la CA se distribuye **fuera de banda**, incluido en el cliente, que es el canal seguro previo que pide el esquema. Si se cambia la llave del proxy basta con emitir otro certificado con la misma CA; el cliente no se recompila.

Generación con `keytool` (JDK 8):

```
keytool -genkeypair -alias sv-ca -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname "CN=SecureVault CA" -ext bc:c -ext ku:c=keyCertSign,cRLSign -validity 365 -storetype PKCS12 -keystore ca.p12
keytool -genkeypair -alias sv-proxy -keyalg RSA -keysize 3072 -sigalg SHA256withRSA -dname "CN=securevault-proxy" -validity 365 -storetype PKCS12 -keystore proxy.p12
keytool -certreq -alias sv-proxy -keystore proxy.p12 -file proxy.csr
keytool -gencert -alias sv-ca -keystore ca.p12 -infile proxy.csr -outfile proxy.cer -sigalg SHA256withRSA -ext ku:c=digitalSignature,keyEncipherment -ext eku=serverAuth -ext san=dns:localhost,ip:127.0.0.1 -validity 365
keytool -exportcert -alias sv-ca -keystore ca.p12 -rfc -file ca.cer
keytool -importcert -alias sv-ca -keystore proxy.p12 -file ca.cer
keytool -importcert -alias sv-proxy -keystore proxy.p12 -file proxy.cer
```

## 3. Canal TLS: el proxy presenta su certificado

```
keytool (usos del certificado)
  digitalSignature  → TLS 1.2 con ECDHE_RSA: el proxy firma los parámetros del intercambio de llaves
  keyEncipherment   → RSA-OAEP: el cliente envuelve la llave de sesión de cada trama CLI1
  serverAuth        → el certificado solo sirve para identificar a un servidor
```

El proxy abre un `SSLServerSocket` (TLS 1.2, `SSLContext` con el `KeyManager` de `proxy.p12`). El cliente abre un `SSLSocket` cuyo `TrustManager` solo confía en `ca.cer` (un almacén de confianza en memoria), como un navegador con su lista de CA. Clase: `securevault.comun.CanalTlsComun`.

En el handshake el proxy envía su cadena (`proxy.cer` + `ca.cer`) y el cliente la valida con PKIX. Después, `CertificadoProxyValidador` repite los controles propios sobre el certificado recibido y, si **cualquier** paso falla, cierra la conexión y muestra "No se pudo verificar la identidad del servidor":

1. `X509Certificate.checkValidity()`: el certificado está vigente.
2. `certificado.verify(llavePublicaDeLaCA)`: lo firmó la CA de SecureVault (`ca.cer`).
3. `getSubjectX500Principal().getName()` es exactamente `CN=securevault-proxy`.
4. `getKeyUsage()` permite `digitalSignature` y `keyEncipherment`.

Si es válido, el cliente usa `certificado.getPublicKey()` para envolver las llaves de sesión de todas las tramas de **esa** conexión. Al reconectarse se repite el handshake.

Con esto un proxy malicioso (Man-in-the-Middle) no puede hacerse pasar por el de SecureVault: aunque genere su propio certificado con el mismo CN, no tiene la llave privada de la CA para firmarlo y el handshake falla. En Wireshark el tramo cliente ↔ proxy se ve como `TLSv1.2 Application Data`.

Un certificado emitido con los comandos de la v2 (solo `keyEncipherment`) **no sirve para TLS**: hay que volver a generar `proxy.p12` con los comandos de la sección 2.

## 4. Petición cliente → proxy

Una línea ASCII terminada en `\n`:

```
CLI1|marcaTiempoMs|nonceB64|llaveEnvueltaB64|cuerpoB64
```

| Campo | Contenido |
|---|---|
| `CLI1` | Versión del protocolo. |
| `marcaTiempoMs` | `System.currentTimeMillis()` del cliente. |
| `nonceB64` | 16 bytes aleatorios (`SecureRandom`) en Base64 (24 caracteres, termina en `==`). |
| `llaveEnvueltaB64` | Llave de sesión AES-256 cifrada con la llave pública del certificado del proxy. |
| `cuerpoB64` | El `Mensaje` de aplicación cifrado con la llave de sesión. |

Cifrado de la llave de sesión (los parámetros OAEP se fijan explícitamente para que cliente y proxy usen SHA-256 también en MGF1):

```java
Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
rsa.init(Cipher.ENCRYPT_MODE, certificadoProxy.getPublicKey(),
        new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));
```

Cifrado del cuerpo, con el mismo formato que `Cripto.cifrarAesGcm` de Core (IV aleatorio de 12 bytes al inicio, etiqueta de 128 bits):

```
encabezado = "CLI1|marcaTiempoMs|nonceB64|llaveEnvueltaB64"
cuerpo     = AES-256/GCM(llaveSesion, Mensaje.codificar(), AAD = encabezado)
```

La etiqueta de AES-GCM cumple la función del hash de integridad del cifrado híbrido: si se altera cualquier bit del cuerpo, de la marca de tiempo, del nonce o de la llave envuelta, el descifrado falla.

## 5. Respuesta proxy → cliente

```
CLI1R|marcaTiempoMs|cuerpoB64
cuerpo = AES-256/GCM(llaveSesion, Mensaje de respuesta, AAD = "CLI1R|marcaTiempoMs|" + nonceB64 de la petición)
```

La respuesta usa la misma llave de sesión de la petición y queda ligada a su nonce, así que una respuesta capturada no se puede reenviar como respuesta de otra petición.

## 6. Lo que hace el proxy, en este orden

El proxy funciona como firewall de aplicación con política **Default Deny**: solo pasa lo que cumple todas las reglas.

1. **Rate limiting por IP** antes de leer nada (token bucket) y máximo de conexiones simultáneas por IP.
2. Handshake TLS 1.2 con su certificado (sección 3), con 10 s como máximo; si falla se registra y se cierra la conexión.
3. **Tamaño máximo de trama: 1 MiB.** Alcanza para el documento de respaldo más grande que acepta Core (512 KB, que tras dos codificaciones Base64 queda en ~940 KB) y está por debajo del tope de 2 MB del servidor.
4. Formato: 5 campos, versión `CLI1`, nonce con el patrón de Core.
5. Marca de tiempo dentro de ±30 s del reloj del proxy.
6. Nonce no repetido en la ventana (replay), con el mismo `RegistroNonces` de Core.
7. Descifrado RSA-OAEP de la llave de sesión y descifrado AES-GCM del cuerpo.
8. **Lista blanca de acciones:** el campo `accion` debe ser una de las 10 de la sección 8. Cualquier otra se rechaza sin llegar al servidor.
9. **Sobrescribe `ipCliente`** con la IP real del socket, igual que el encabezado `X-Forwarded-For` de un reverse proxy: así el servidor registra en la bitácora la IP original. Nunca se usa el valor que mande el cliente.
10. **Circuit breaker:** si el circuito está abierto (sección 7), no intenta contactar al servidor y responde de inmediato con un error cifrado.
11. Sella el mensaje con `CanalSeguroProxy.sellar`, lo envía al servidor configurado, abre la respuesta con `CanalSeguroProxy.abrir` y la cifra de regreso con la llave de sesión (sección 5).

Si falla cualquier paso del 1 al 8, el proxy **cierra la conexión sin responder** y escribe en su consola solo la fecha, la IP y el motivo (nunca secretos, tokens ni el contenido del mensaje). El cliente muestra un mensaje genérico ("No fue posible comunicarse con el servidor").

Si el servidor no responde (paso 10 o 11), el cliente sí recibe una respuesta cifrada con `estado=ERROR` y `mensaje=Servicio no disponible temporalmente`, porque en ese punto la petición ya se validó.

La conexión cliente ↔ proxy puede ser persistente (varias tramas por socket, como hace Core); cada trama lleva su propia llave de sesión y su propio nonce.

## 7. Disponibilidad: timeouts y circuit breaker

Controles contra denegación de servicio, además del rate limiting y el tamaño máximo de trama. Los valores son constantes con nombre en el código.

| Control | Valor | Para qué |
|---|---|---|
| Rate limiting por IP (token bucket) | 5 peticiones/s con ráfaga de 10 (`SV_PROXY_PETICIONES_POR_SEGUNDO`); cada conexión nueva y cada trama gastan una ficha | Una IP no puede inundar al proxy ni al servidor; al exceder, el proxy cierra la conexión. |
| Conexiones simultáneas por IP | 5 (`SV_PROXY_CONEXIONES_POR_IP`) | Una sola IP no puede ocupar todos los hilos del proxy. |
| Inactividad del socket del cliente (`setSoTimeout`) | 60 s, igual que Core | Libera hilos de clientes que abren conexión y no envían nada. |
| Tiempo máximo para recibir una trama completa | 10 s | Evita que un cliente lento (tipo Slowloris) retenga un hilo enviando bytes de a poco. |
| Timeout de conexión al servidor | 3 s | El proxy no se queda esperando si el servidor está caído. |
| Timeout de respuesta del servidor | 10 s | Igual, una vez conectado. |
| Circuit breaker | Se abre tras 5 fallos seguidos del servidor; queda abierto 30 s; luego deja pasar una petición de prueba y, si funciona, se cierra | Mientras el servidor está caído, el proxy rechaza al instante en vez de acumular hilos esperando. |
| Hilos del proxy | Pool de tamaño fijo | Un pico de conexiones no agota la memoria del proxy. |

## 8. Contenido del `Mensaje` (definido por Core)

Formato `clave=Base64(valor)` separado por `&` (clase `Mensaje`). Toda petición lleva `accion`; todas salvo `LOGIN` llevan `token`. Las respuestas traen `estado` = `OK` o `ERROR` (+ `mensaje`).

Estas 10 acciones forman la lista blanca del paso 8. Para no duplicar la lista que ya está en `Despachador`, se define una sola vez en el módulo común (sección 10) y la usan el proxy y el servidor.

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

## 9. Configuración y manejo de secretos del proxy

| Variable | Valor |
|---|---|
| `SV_PROXY_HOST`, `SV_PROXY_PUERTO` | Dónde escucha el proxy (por defecto `0.0.0.0` y `8443`). |
| `SV_SERVIDOR_HOST`, `SV_SERVIDOR_PUERTO` | Servidor central (por defecto `127.0.0.1` y `9443`). Es el único destino al que reenvía el proxy. |
| `SV_ACCESS_KEY_ID`, `SV_PSK` | Las mismas que el servidor. |
| `SV_PROXY_KEYSTORE`, `SV_PROXY_KEYSTORE_CONTRASENA` | Ruta de `proxy.p12` y su contraseña. |
| `SV_PROXY_PETICIONES_POR_SEGUNDO`, `SV_PROXY_CONEXIONES_POR_IP` | Límites de rate limiting (opcionales). |

Reglas para los secretos:

- **Access Key ID:** al arrancar, el proxy valida su formato (`^[A-Za-z0-9-]{8,64}$`) y no inicia si no cumple. C: el valor que usen en el servidor debe cumplir ese patrón.
- **PSK:** se decodifica de Base64 a `byte[]` en cuanto se lee y el proxy no arranca si mide menos de 32 bytes. Solo se usa para crear el `CanalSeguroProxy`, que guarda las llaves derivadas. Limitación conocida: `System.getenv` devuelve un `String` que Java no permite borrar; se documenta como riesgo residual.
- **Contraseña del keystore:** se convierte a `char[]` para `KeyStore.load` y se borra con `Arrays.fill` justo después.
- **Ningún secreto se imprime** en la consola ni en mensajes de excepción.
- **Rotación:** la PSK se rota cambiando `SV_PSK` en proxy y servidor y reiniciando ambos. El certificado del proxy se renueva emitiendo otro con la CA, sin tocar el cliente.

## 10. Módulo común (`SecureVault-Comun`, paquete `securevault.comun`)

Implementado el domingo 6 de diciembre para no duplicar código entre Core, Consola y Cliente:

- **Movidas desde Core** (mismo comportamiento): `Cripto`, `Mensaje`, `CanalSeguroProxy`, `RegistroNonces`, `ExcepcionSeguridad` y `ExcepcionValidacion`. Core ahora las importa de `securevault.comun`.
- **`AccionPermitida`**: enum con las 10 acciones de la sección 8. `Despachador` de Core lo usa para los permisos por rol y el proxy para la lista blanca.
- **Clases nuevas de B:**
  - `CifradoHibrido`: envolver y abrir la llave de sesión con RSA-OAEP (SHA-256 en OAEP y MGF1).
  - `ContextoSesion`: llave de sesión + nonce de una petición; se borra al cerrarlo.
  - `CanalCliente`: lado del cliente; arma tramas `CLI1` y abre `CLI1R`. Define `TAMANO_MAXIMO_TRAMA` (1 MiB).
  - `ReceptorCliente` y `PeticionRecibida`: lado del proxy; abre `CLI1` (pasos 4 a 7 de la sección 6) y arma `CLI1R`.
  - `CanalTlsComun` y `CertificadoProxyValidador`: canal TLS 1.2 y los 4 pasos de la sección 3.
  - `TransporteTramas`: leer y escribir una trama por línea con tope de tamaño.
  - Internas: `ControlRepeticion` (ventana de tiempo y nonces, compartida por los dos tramos), `CuerpoCifrado`, `FormatoTrama` y `FormatoTramaCliente`.
- **Certificados:** se generan a mano con los comandos `keytool` de la sección 2, en una carpeta fuera del repo.

Core, Consola y Cliente compilan incluyendo las fuentes de `SecureVault-Comun/src`.
