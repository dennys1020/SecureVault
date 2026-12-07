<#
.SYNOPSIS
    Genera la CA de SecureVault y el certificado del proxy firmado por ella
    (docs/protocolo-cliente-proxy.md, sección 2).

.DESCRIPTION
    Crea en la carpeta destino (que debe estar FUERA del repositorio):
      ca.p12     llave privada de la CA. Guardarla aparte; no va al repo ni a la máquina del proxy.
      ca.cer     certificado público de la CA. Se incluye en el cliente JavaFX.
      proxy.p12  llave privada del proxy + su certificado firmado por la CA. Lo usa el proxy.
      proxy.cer  certificado público del proxy (copia de referencia).
    Las contraseñas se piden de forma oculta y solo existen como variables de entorno de este proceso
    mientras corre keytool; al terminar se eliminan.

.EXAMPLE
    .\generar-certificados.ps1 -Destino C:\SecureVault-llaves
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Destino,
    [int]$DiasDeVigencia = 365
)

$ErrorActionPreference = 'Stop'

$TamanoDeLlave = 3072
$TipoDeAlmacen = 'PKCS12'
$AliasCa = 'sv-ca'
$AliasProxy = 'sv-proxy'
$NombreCa = 'CN=SecureVault CA'
$NombreProxy = 'CN=securevault-proxy'
$VariableContrasenaCa = 'SV_CA_CONTRASENA'
$VariableContrasenaProxy = 'SV_PROXY_KEYSTORE_CONTRASENA'

function Obtener-Keytool {
    $comando = Get-Command keytool -ErrorAction SilentlyContinue
    if ($null -ne $comando) {
        $ruta = $comando.Source
    } elseif ($env:JAVA_HOME) {
        $ruta = Join-Path $env:JAVA_HOME 'bin\keytool.exe'
    } else {
        throw 'No se encontró keytool. Agrega el bin del JDK 8 al PATH o define JAVA_HOME.'
    }
    $ruta
}

function Leer-Contrasena([string]$Mensaje) {
    $segura = Read-Host -AsSecureString $Mensaje
    $puntero = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($segura)
    try {
        [Runtime.InteropServices.Marshal]::PtrToStringBSTR($puntero)
    } finally {
        [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($puntero)
    }
}

function Invocar-Keytool([string[]]$Argumentos) {
    & $script:Keytool @Argumentos
    if ($LASTEXITCODE -ne 0) {
        throw "keytool falló en: $($Argumentos[0])"
    }
}

$script:Keytool = Obtener-Keytool
$repositorio = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path.TrimEnd('\') + '\'
New-Item -ItemType Directory -Force -Path $Destino | Out-Null
$carpeta = (Resolve-Path $Destino).Path.TrimEnd('\') + '\'
if ($carpeta.StartsWith($repositorio, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'La carpeta destino debe estar fuera del repositorio: las llaves privadas nunca se suben a GitHub.'
}

$caP12 = Join-Path $carpeta 'ca.p12'
$caCer = Join-Path $carpeta 'ca.cer'
$proxyP12 = Join-Path $carpeta 'proxy.p12'
$proxyCsr = Join-Path $carpeta 'proxy.csr'
$proxyCer = Join-Path $carpeta 'proxy.cer'
if ((Test-Path $caP12) -or (Test-Path $proxyP12)) {
    throw "Ya existen llaves en $carpeta. Muévelas o bórralas antes de generar nuevas."
}

try {
    Set-Item -Path "Env:$VariableContrasenaCa" -Value (Leer-Contrasena 'Contraseña para ca.p12 (llave de la CA)')
    Set-Item -Path "Env:$VariableContrasenaProxy" -Value (Leer-Contrasena 'Contraseña para proxy.p12 (la que usará el proxy)')
    $credencialesCa = @('-storetype', $TipoDeAlmacen, '-storepass:env', $VariableContrasenaCa, '-keypass:env', $VariableContrasenaCa)
    $credencialesProxy = @('-storetype', $TipoDeAlmacen, '-storepass:env', $VariableContrasenaProxy, '-keypass:env', $VariableContrasenaProxy)

    Invocar-Keytool (@('-genkeypair', '-alias', $AliasCa, '-keyalg', 'RSA', '-keysize', $TamanoDeLlave,
        '-dname', $NombreCa, '-ext', 'bc:c', '-ext', 'ku:c=keyCertSign,cRLSign',
        '-validity', $DiasDeVigencia, '-keystore', $caP12) + $credencialesCa)
    Invocar-Keytool (@('-genkeypair', '-alias', $AliasProxy, '-keyalg', 'RSA', '-keysize', $TamanoDeLlave,
        '-dname', $NombreProxy, '-validity', $DiasDeVigencia, '-keystore', $proxyP12) + $credencialesProxy)
    Invocar-Keytool (@('-certreq', '-alias', $AliasProxy, '-keystore', $proxyP12, '-file', $proxyCsr) + $credencialesProxy)
    Invocar-Keytool (@('-gencert', '-alias', $AliasCa, '-keystore', $caP12, '-infile', $proxyCsr,
        '-outfile', $proxyCer, '-ext', 'ku:c=keyEncipherment', '-validity', $DiasDeVigencia) + $credencialesCa)
    Invocar-Keytool (@('-exportcert', '-alias', $AliasCa, '-keystore', $caP12, '-rfc', '-file', $caCer) + $credencialesCa)
    Invocar-Keytool (@('-importcert', '-noprompt', '-alias', $AliasCa, '-keystore', $proxyP12, '-file', $caCer) + $credencialesProxy)
    Invocar-Keytool (@('-importcert', '-alias', $AliasProxy, '-keystore', $proxyP12, '-file', $proxyCer) + $credencialesProxy)
} finally {
    Remove-Item -Path "Env:$VariableContrasenaCa" -ErrorAction SilentlyContinue
    Remove-Item -Path "Env:$VariableContrasenaProxy" -ErrorAction SilentlyContinue
    Remove-Item -Path $proxyCsr -ErrorAction SilentlyContinue
}

Write-Host ''
Write-Host "Listo. Archivos en $carpeta"
Write-Host '  ca.p12    -> guárdalo aparte (no al repo, no a la máquina del proxy)'
Write-Host '  ca.cer    -> pásalo a A para incluirlo en el cliente JavaFX'
Write-Host '  proxy.p12 -> lo usa el proxy (SV_PROXY_KEYSTORE y SV_PROXY_KEYSTORE_CONTRASENA)'
