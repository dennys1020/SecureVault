# SecureVault

Sistema de gestión y autorización de órdenes financieras críticas (proyecto final de Aspectos de Seguridad para el Desarrollo de Software). Java 8, JavaFX, Sockets TCP/IP y MySQL.

| Carpeta | Componente | Responsable |
|---|---|---|
| `SecureVault-Cliente/` | Cliente JavaFX (Operador, Autorizador, Auditor) | A |
| `SecureVault-Comun/` | Módulo común: tramas, AES/GCM, RSA-OAEP, certificados, lista blanca de acciones | B |
| `SecureVault-Consola/` | Proxy / firewall de aplicación | B |
| `SecureVault-Core/` | Servidor central + script MySQL | C |
| `docs/` | Casos de uso, secuencia, matriz de vulnerabilidades, pruebas | Todos |

## Compilar y desplegar en tres computadoras

Compila desde la raíz con Maven 3.9 y el **JDK 8 con JavaFX**:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk1.8.0_202'
mvn clean package
```

Los tres proyectos tienen su propio `pom.xml`. Pueden compilarse por separado
con `mvn -f RUTA_AL_PROYECTO/pom.xml clean package` desde el mismo repositorio.
El POM raíz y `SecureVault-Comun/src` se comparten durante la compilación.
En las máquinas de destino solo se requieren los archivos de ejecución.

| Computadora | JAR generado | Archivos adicionales |
|---|---|---|
| Cliente | `SecureVault-Cliente/target/securevault-cliente-1.0-SNAPSHOT.jar` | Certificado público `ca.cer`. La firma automática requiere Windows. |
| Proxy | `SecureVault-Consola/target/securevault-proxy-1.0-SNAPSHOT.jar` | `proxy.p12` firmado por la CA de SecureVault |
| Servidor central y MySQL | `SecureVault-Core/target/securevault-core-1.0-SNAPSHOT.jar` | Script de base de datos `securevault.sql` (se entrega por separado, no está en el repo) |

El JAR del servidor incluye MySQL Connector/J. Usa el JDK 8 con JavaFX en el
cliente y Java 8 en los dos procesos de consola. Conserva `ca.p12` con el
responsable de la CA, fuera de las máquinas de ejecución y del repositorio.

### Red y orden de arranque

1. **Servidor y MySQL.** Inicia MySQL local, aplica el SQL solo en una base de
   prueba nueva o prescindible y configura `SV_BD_CONTRASENA`,
   `SV_LLAVE_TOKEN`, `SV_LLAVE_BD`, `SV_ACCESS_KEY_ID` y `SV_PSK`.
   Pon la IP LAN del servidor en `SV_HOST` y la IP LAN del proxy en
   `SV_IP_PROXY`. MySQL puede permanecer en `127.0.0.1:3306`.
2. **Proxy.** Configura `SV_PROXY_HOST` con su IP LAN y `SV_SERVIDOR_HOST`
   con la IP LAN del servidor. Usa los mismos valores de `SV_ACCESS_KEY_ID`
   y `SV_PSK` que el servidor, y define `SV_PROXY_KEYSTORE` y
   `SV_PROXY_KEYSTORE_CONTRASENA`.
3. **Cliente.** Pon la IP LAN del proxy en `SV_PROXY_HOST` y la ruta al
   certificado público de la CA en `SV_CLIENTE_CA`.

Ejecuta en cada máquina, desde la carpeta donde copiaste el JAR correspondiente:

```powershell
# Servidor central, una vez activo MySQL
& "$env:JAVA_HOME\bin\java.exe" -jar .\securevault-core-1.0-SNAPSHOT.jar
# Proxy, una vez activo el servidor
& "$env:JAVA_HOME\bin\java.exe" -jar .\securevault-proxy-1.0-SNAPSHOT.jar
# Cliente, una vez activo el proxy
& "$env:JAVA_HOME\bin\java.exe" -jar .\securevault-cliente-1.0-SNAPSHOT.jar
```

En la LAN, permite TCP 8443 del cliente al proxy y TCP 9443 solo del proxy al
servidor. Conserva los relojes sincronizados y guarda las llaves fuera de Git.
Mantén `SV_LLAVE_BD` estable para poder leer los datos ya cifrados.


## Registros de operación

Cada aplicación crea una carpeta `logs` en su directorio de trabajo. Para usar
otra ubicación, definan `SV_LOG_DIR` antes del arranque. Los archivos activos
son `cliente-0.log`, `proxy-0.log` y `servidor-0.log`. Se mantienen hasta cinco
archivos de aproximadamente 1 MiB por aplicación. Las fechas se registran en UTC.

Los registros locales muestran errores de conexión, rechazos y resultados de
inicio de sesión, registro de llaves, órdenes, decisiones, auditoría y cierre
de sesión. La bitácora encadenada de seguridad se conserva en MySQL y se consulta
desde el rol Auditor. Los archivos locales quedan fuera de Git.


## SecureVault-Cliente

Para probar el inicio de sesión, inicia el servidor central y el proxy. Consigue el
certificado público `ca.cer` del equipo que administra el proxy, por un canal confiable.
Desde la raíz del repositorio, configura la conexión y ejecuta el cliente en PowerShell:

```powershell
$env:SV_CLIENTE_CA = 'C:\SecureVault-llaves\ca.cer'
$env:SV_PROXY_HOST = '127.0.0.1'
$env:SV_PROXY_PUERTO = '8443'
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\SecureVault-Cliente\ejecutar-cliente.ps1
```

Cambia la dirección si el proxy corre en otra máquina. Si omites esas variables,
el cliente busca `ca.cer` en `SecureVault-Cliente` y se conecta a `127.0.0.1:8443`.
El script compila el cliente y el módulo compartido con Java 8 y JavaFX.


### Compilar con Maven

Usa Maven 3.9 y un JDK 8 que incluya JavaFX. En PowerShell, desde la raíz del repositorio:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Java\jdk1.8.0_202'
mvn -f .\SecureVault-Cliente\pom.xml clean package
& "$env:JAVA_HOME\bin\java.exe" -jar .\SecureVault-Cliente\target\securevault-cliente-1.0-SNAPSHOT.jar
```

El JAR contiene las clases de `SecureVault-Comun` y las vistas, estilos e imágenes del cliente.
Para iniciar sesión, configura las variables del proxy descritas arriba. Al ejecutar desde la raíz
con el JAR, usa una ruta absoluta en `SV_CLIENTE_CA`.


### Llaves de usuario y operaciones

El cliente prepara la firma al crear o decidir una orden por primera vez.
Windows protege la clave privada en el perfil local. El cliente registra la
clave pública en el servidor para que este pueda verificar las firmas.

Si la cuenta ya tiene una firma registrada, importa su PKCS12 original desde
el mismo perfil de Windows. Usa el mismo certificado que tiene configurado
el cliente. El comando solicita la contraseña del PKCS12 y conserva el archivo
de origen.

```powershell
& "$env:JAVA_HOME\bin\java.exe" -cp .\securevault-cliente-1.0-SNAPSHOT.jar `
    securevault.cliente.seguridad.AlmacenLlavesLocalServicio operador2 `
    .\ca.cer "$env:USERPROFILE\operador2.p12" firma
```

- **Operador**. Crea una orden con monto, beneficiario, descripción y respaldo
  de 1 byte a 512 KB. Consulta su estado desde **Mis órdenes**.
- **Autorizador**. Consulta pendientes, verifica la firma y confirma la
  aprobación o el rechazo con su llave local y el código que le llega por correo
  (botón **Enviar código a mi correo**), escrito con el teclado virtual.
- **Auditor**. Consulta los registros y ejecuta **Verificar integridad** para
  comprobar la cadena SHA-256.
- **Cerrar sesión**. Solicita revocar el token y vuelve a la pantalla de acceso.


## SecureVault-Core

### Base de datos
El script `securevault.sql` se entrega por separado (el repositorio solo contiene código). Ejecútalo como root desde la carpeta donde lo tengas:
```
Get-Content securevault.sql -Encoding UTF8 | mysql -u root -p --default-character-set=utf8mb4
```
Crea las tablas `usuarios`, `roles`, `ordenes`, `tokens_revocados` y `bitacora_seguridad`, los datos de demostración y el usuario JDBC `sv_core` (SELECT, INSERT, UPDATE en tablas operativas; solo SELECT, INSERT en la bitácora). Cambia su contraseña antes de usarlo.

Usuarios de demostración: `operador1`, `operador2`, `autorizador1`, `autorizador2`, `auditor1` (contraseña `SecureVault#2026`).

**Segundo factor por correo.** Ya no hay PIN en la base de datos. Al iniciar sesión, el usuario escribe usuario y contraseña y pulsa **Enviar código a mi correo**; el servidor valida la contraseña y envía un código de 6 dígitos desde `sistemapp@gmail.com` al correo registrado en `usuarios.correo`. El código vence en 5 minutos, admite 3 intentos, es de un solo uso y solo su hash PBKDF2 vive en memoria del servidor. El autorizador recibe otro código igual para cada aprobación o rechazo. Para una base existente, ejecuta `migracion-correo.sql` en lugar de volver a importar todo.

### Variables de entorno
| Variable | Valor |
|---|---|
| `SV_ACCESS_KEY_ID` | identificador de la llave compartida con el proxy |
| `SV_PSK` | PSK en Base64 (≥ 32 bytes), la misma que usa el proxy |
| `SV_LLAVE_TOKEN` | llave HMAC de los tokens en Base64 (≥ 32 bytes) |
| `SV_LLAVE_BD` | llave AES-256 del cifrado en reposo en Base64 (32 bytes) |
| `SV_BD_CONTRASENA` | contraseña de `sv_core` |
| `SV_CORREO_CONTRASENA` | contraseña de aplicación de Gmail de la cuenta remitente (16 letras; los espacios se ignoran) |
| `SV_CORREO_REMITENTE`, `SV_SMTP_HOST`, `SV_SMTP_PUERTO` | opcionales: `sistemapp@gmail.com`, `smtp.gmail.com`, `465` |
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
java -cp "out;mysql-connector-j-8.4.0.jar" securevault.nucleo.ServidorCentral
```

Pruebas sin BD: `java -cp out securevault.nucleo.herramientas.PruebasSinBaseDeDatos`
Cliente de prueba (hace de proxy + cliente): `java -cp "out;mysql-connector-j-8.4.0.jar" securevault.nucleo.herramientas.ClienteDePrueba escenario | token-alterado | firma-alterada | hmac-alterado | auditar`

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
| `VariablesEntorno` | Leer la configuración (y las llaves en Base64) desde variables de entorno; la usan Core y el proxy. |
| `CanalTlsComun`, `CertificadoProxyValidador` | Canal TLS 1.2 (`SSLServerSocket` / `SSLSocket`) y validación del certificado del proxy contra la CA. |
| `CifradoHibrido`, `ContextoSesion`, `CanalCliente`, `ReceptorCliente`, `PeticionRecibida` | Cifrado híbrido del tramo cliente ↔ proxy (`CLI1` / `CLI1R`). |

### Uso desde el cliente (A)
```java
// Al conectar: handshake TLS y validación del certificado del proxy
X509Certificate certificadoCa = CertificadoProxyValidador.leerCertificado(archivoCaCer);
SSLSocket socket = (SSLSocket) CanalTlsComun.crearFabricaCliente(certificadoCa).createSocket(host, puerto);
CanalCliente canal = new CanalCliente(CanalTlsComun.negociarConProxy(socket, certificadoCa));

// En cada petición: llave de sesión nueva, se borra al salir del try
try (ContextoSesion contexto = ContextoSesion.nuevo()) {
    TransporteTramas.escribir(salida, canal.sellarPeticion(mensaje, contexto, System.currentTimeMillis()));
    Mensaje respuesta = CanalCliente.abrirRespuesta(TransporteTramas.leer(entrada, CanalCliente.TAMANO_MAXIMO_TRAMA), contexto);
}
```
Si cualquier paso lanza `ExcepcionSeguridad`, el cliente cierra la conexión y muestra un mensaje genérico.

## SecureVault-Consola (proxy)

Escucha con TLS 1.2 en el puerto 8443, presenta su certificado en el handshake, abre las tramas del cliente, aplica la lista blanca de acciones, sobrescribe `ipCliente` con la IP real y reenvía cada petición al servidor con `CanalSeguroProxy`. Cualquier trama inválida se registra en la consola (fecha, IP y motivo) y la conexión se cierra sin responder.

### Ejecutar
Primero genera los certificados (ver abajo). Luego define las variables en la terminal donde vas a arrancar el proxy, o en un archivo `entorno-proxy.ps1` fuera del control de versiones (el `.gitignore` ya excluye `entorno*.ps1`):
```powershell
$env:SV_ACCESS_KEY_ID = 'la-misma-del-servidor'
$env:SV_PSK = 'la-misma-del-servidor (Base64, 32 bytes o más)'
$env:SV_PROXY_KEYSTORE = 'C:\SecureVault-llaves\proxy.p12'
$env:SV_PROXY_KEYSTORE_CONTRASENA = 'la-que-pusiste-al-generar-proxy.p12'
```
Compila el proxy junto con `SecureVault-Comun` y arráncalo desde la raíz del repo:
```powershell
$jdk = 'C:\Program Files\Java\jdk1.8.0_202'
$fuentes = (Get-ChildItem SecureVault-Consola\src, SecureVault-Comun\src -Recurse -Filter *.java).FullName
New-Item -ItemType Directory -Force SecureVault-Consola\out | Out-Null
& "$jdk\bin\javac.exe" -encoding UTF-8 -d SecureVault-Consola\out $fuentes
& "$jdk\bin\java.exe" -cp SecureVault-Consola\out securevault.consola.ProxyAplicacion
```
Opcionales: `SV_PROXY_HOST`/`SV_PROXY_PUERTO` (por defecto `0.0.0.0:8443`) y `SV_SERVIDOR_HOST`/`SV_SERVIDOR_PUERTO` (por defecto `127.0.0.1:9443`). El proxy no arranca si falta una variable, si el Access Key ID no cumple `^[A-Za-z0-9-]{8,64}$` o si la PSK mide menos de 32 bytes.

### Probar sin el cliente JavaFX
`securevault.consola.herramientas.ClienteDePruebaProxy` valida el certificado del proxy y hace `LOGIN` + `LOGOUT`, o envía una acción fuera de la lista blanca:
```
$env:SV_CA_CERTIFICADO = 'C:\SecureVault-llaves\ca.cer'
$env:SV_PRUEBA_CONTRASENA = '...'   # el código de acceso se pide en la consola al llegar por correo
java -cp SecureVault-Consola\out securevault.consola.herramientas.ClienteDePruebaProxy login operador1
java -cp SecureVault-Consola\out securevault.consola.herramientas.ClienteDePruebaProxy accion-no-permitida
```

### Controles contra denegación de servicio
Rate limiting por IP (5 peticiones/s, ráfaga de 10), máximo 5 conexiones simultáneas por IP, 60 s de inactividad, 10 s para completar una trama (Slowloris), timeouts hacia el servidor (3 s para conectar, 10 s para responder) y circuit breaker (se abre tras 5 fallos seguidos del servidor, 30 s). Detalle en la sección 7 del protocolo.

`PruebaDenegacionServicio` genera la evidencia de cada control (con el proxy corriendo y las mismas variables del cliente de prueba):
```
java -cp SecureVault-Consola\out securevault.consola.herramientas.PruebaDenegacionServicio peticiones
java -cp SecureVault-Consola\out securevault.consola.herramientas.PruebaDenegacionServicio conexiones
java -cp SecureVault-Consola\out securevault.consola.herramientas.PruebaDenegacionServicio lenta
```
Resultados esperados: la conexión se corta tras unas 10 peticiones; de 20 conexiones solo se aceptan 5; la trama lenta se corta a los 10 s. Cada rechazo aparece en la consola del proxy.

### Protocolo cliente ↔ proxy
Dentro de un canal TLS 1.2 (el proxy se identifica con un certificado firmado por la CA de SecureVault), cifrado híbrido (RSA-OAEP con SHA-256 + AES-256/GCM con una llave de sesión nueva por petición), una línea por mensaje:
```
CLI1|marcaTiempoMs|nonceB64|llaveEnvueltaB64|cuerpoB64
CLI1R|marcaTiempoMs|cuerpoB64
```
Detalle de los campos, validaciones del proxy, catálogo de acciones y variables de entorno: [`docs/protocolo-cliente-proxy.md`](docs/protocolo-cliente-proxy.md).

### Certificados
Se generan a mano con `keytool` (JDK 8) en una carpeta fuera del repo, por ejemplo `C:\SecureVault-llaves`, con los comandos de la sección 2 de [`docs/protocolo-cliente-proxy.md`](docs/protocolo-cliente-proxy.md). `keytool` pide la contraseña de cada almacén. Si tu `proxy.p12` se generó con los comandos anteriores (solo `keyEncipherment`), vuelve a generarlo: TLS exige `digitalSignature` y `serverAuth`.
Pide dos contraseñas (CA y proxy) y genera `ca.p12`, `ca.cer`, `proxy.p12` y `proxy.cer` en una carpeta fuera del repo. `ca.cer` va al cliente, `proxy.p12` al proxy y `ca.p12` se guarda aparte.
