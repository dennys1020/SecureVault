# SecureVault

Sistema de gestión y autorización de órdenes financieras críticas (proyecto final de Aspectos de Seguridad para el Desarrollo de Software). Java 8, JavaFX, Sockets TCP/IP y MySQL.

| Carpeta | Componente | Responsable |
|---|---|---|
| `SecureVault-Cliente/` | Cliente JavaFX (Operador, Autorizador, Auditor) | A |
| `SecureVault-Comun/` | Módulo común: tramas, AES/GCM, RSA-OAEP, certificados, lista blanca de acciones | B |
| `SecureVault-Consola/` | Proxy / firewall de aplicación | B |
| `SecureVault-Core/` | Servidor central + script MySQL | C |
| `docs/` | Casos de uso, secuencia, matriz de vulnerabilidades, pruebas | Todos |

## SecureVault-Core

### Base de datos
```
mysql -u root -p --default-character-set=utf8mb4 < SecureVault-Core/sql/securevault.sql
```
Crea las tablas `usuarios`, `roles`, `ordenes`, `tokens_revocados` y `bitacora_seguridad`, los datos de demostración y el usuario JDBC `sv_core` (SELECT, INSERT, UPDATE en tablas operativas; solo SELECT, INSERT en la bitácora). Cambia su contraseña antes de usarlo.

Usuarios de demostración: `operador1`, `operador2`, `autorizador1`, `autorizador2`, `auditor1` (contraseña `SecureVault#2026`, PIN `246810`).

### Variables de entorno
| Variable | Valor |
|---|---|
| `SV_ACCESS_KEY_ID` | identificador de la llave compartida con el proxy |
| `SV_PSK` | PSK en Base64 (≥ 32 bytes), la misma que usa el proxy |
| `SV_LLAVE_TOKEN` | llave HMAC de los tokens en Base64 (≥ 32 bytes) |
| `SV_LLAVE_BD` | llave AES-256 del cifrado en reposo en Base64 (32 bytes) |
| `SV_BD_CONTRASENA` | contraseña de `sv_core` |
| `SV_BD_URL`, `SV_BD_USUARIO`, `SV_HOST`, `SV_PUERTO`, `SV_IP_PROXY` | opcionales |

Generar una llave en PowerShell:
```
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); [Convert]::ToBase64String($b)
```

### Compilar y ejecutar
```
cd SecureVault-Core
New-Item -ItemType Directory -Force out
javac -encoding UTF-8 -d out (Get-ChildItem -Recurse -Path src, ..\SecureVault-Comun\src -Filter *.java).FullName
java -cp "out;mysql-connector-j-8.4.0.jar" securevault.core.ServidorCentral
```

Pruebas sin BD: `java -cp out securevault.core.herramientas.PruebasSinBaseDeDatos`
Cliente de prueba (hace de proxy + cliente): `java -cp "out;mysql-connector-j-8.4.0.jar" securevault.core.herramientas.ClienteDePrueba escenario | token-alterado | firma-alterada | hmac-alterado | auditar`

### Protocolo (acordar con A y B)
Trama proxy ↔ servidor, una línea por mensaje:
```
SV1|accessKeyId|marcaTiempoMs|nonceB64|cuerpoB64|hmacB64
cuerpo = AES-256/GCM(HMAC(PSK,"SecureVault/v1/enc"), mensaje, AAD="SV1|accessKeyId|marcaTiempoMs|nonceB64")
hmac   = HmacSHA256(HMAC(PSK,"SecureVault/v1/mac"), "SV1|accessKeyId|marcaTiempoMs|nonceB64|cuerpoB64")
```
La implementación está en el módulo común: `securevault.comun.CanalSeguroProxy`.

Textos que firma el cliente (SHA256withRSA, UTF-8):
```
SV-ORDEN|v1|usuario|monto con 2 decimales|beneficiario|descripcion|sha256hex(documento)|marcaTiempo
SV-DECISION|v1|idOrden|APROBADA o RECHAZADA|autorizador|sha256hex(firma del solicitante)|marcaTiempo
```

## SecureVault-Comun (módulo común)

Código compartido por Core, Consola y Cliente, para no duplicarlo. Cada componente compila incluyendo `SecureVault-Comun/src` (ver el `javac` de Core).

| Clase | Para qué |
|---|---|
| `Cripto`, `Mensaje`, `CanalSeguroProxy`, `ExcepcionSeguridad`, `ExcepcionValidacion` | Movidas desde Core sin cambiar su comportamiento (tramo proxy ↔ servidor y formato de mensajes). |
| `AccionPermitida` | Lista blanca de acciones. El servidor la usa para los permisos por rol y el proxy para rechazar cualquier otra. |
| `TransporteTramas` | Leer y escribir una trama por línea, con tope de tamaño. |
| `SaludoProxy`, `ValidadorCertificadoProxy` | Saludo `CERT1` y validación del certificado del proxy contra la CA. |
| `CifradoHibrido`, `ContextoSesion`, `CanalCliente`, `ReceptorCliente`, `PeticionRecibida` | Cifrado híbrido del tramo cliente ↔ proxy (`CLI1` / `CLI1R`). |

### Uso desde el cliente (A)
```java
// Al conectar: validar el certificado del proxy
ValidadorCertificadoProxy validador = new ValidadorCertificadoProxy(ValidadorCertificadoProxy.leerCertificado(archivoCaCer));
PublicKey llaveProxy = validador.validar(SaludoProxy.leerCertificado(TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA)));
CanalCliente canal = new CanalCliente(llaveProxy);

// En cada petición: llave de sesión nueva, se borra al salir del try
try (ContextoSesion contexto = ContextoSesion.nuevo()) {
    TransporteTramas.escribir(salida, canal.sellarPeticion(mensaje, contexto, System.currentTimeMillis()));
    Mensaje respuesta = CanalCliente.abrirRespuesta(TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA), contexto);
}
```
Si cualquier paso lanza `ExcepcionSeguridad`, el cliente cierra la conexión y muestra un mensaje genérico.

## SecureVault-Consola (proxy)

Escucha en el puerto 8443, recibe las tramas del cliente y las reenvía al servidor con `CanalSeguroProxy`.

### Protocolo cliente ↔ proxy
Cifrado híbrido (RSA-OAEP con SHA-256 + AES-256/GCM con una llave de sesión nueva por petición), una línea por mensaje:
```
CERT1|certificadoDerB64            (el proxy se identifica con un certificado firmado por la CA de SecureVault)
CLI1|marcaTiempoMs|nonceB64|llaveEnvueltaB64|cuerpoB64
CLI1R|marcaTiempoMs|cuerpoB64
```
Detalle de los campos, validaciones del proxy, catálogo de acciones y variables de entorno: [`docs/protocolo-cliente-proxy.md`](docs/protocolo-cliente-proxy.md).

### Certificados
```
.\SecureVault-Consola\scripts\generar-certificados.ps1 -Destino C:\SecureVault-llaves
```
Pide dos contraseñas (CA y proxy) y genera `ca.p12`, `ca.cer`, `proxy.p12` y `proxy.cer` en una carpeta fuera del repo. `ca.cer` va al cliente, `proxy.p12` al proxy y `ca.p12` se guarda aparte.
