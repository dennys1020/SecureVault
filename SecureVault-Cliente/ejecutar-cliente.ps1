param(
    [string]$Jdk = 'C:\Program Files\Java\jdk1.8.0_202'
)

$ErrorActionPreference = 'Stop'
$compilador = Join-Path $Jdk 'bin\javac.exe'
$java = Join-Path $Jdk 'bin\java.exe'
$javafx = Join-Path $Jdk 'jre\lib\ext\jfxrt.jar'
if (!(Test-Path -LiteralPath $compilador) -or !(Test-Path -LiteralPath $javafx)) {
    throw 'Indica la carpeta de un JDK 8 con JavaFX mediante -Jdk.'
}

Push-Location -LiteralPath $PSScriptRoot
try {
    $salida = Join-Path $PSScriptRoot 'out'
    $recursos = Join-Path $PSScriptRoot 'resources'
    $logs = Join-Path $PSScriptRoot 'logs'
    New-Item -ItemType Directory -Force -Path $salida, $logs | Out-Null
    $fuentes = (Get-ChildItem -LiteralPath 'src', '../SecureVault-Comun/src' -Recurse -Filter '*.java').FullName
    & $compilador -encoding UTF-8 -d $salida $fuentes
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $opcionesJvm = @(
        "-XX:ErrorFile=$(Join-Path $logs 'hs_err_pid%p.log')"
        "-XX:ReplayDataFile=$(Join-Path $logs 'replay_pid%p.log')"
    )
    & $java @opcionesJvm -cp "$recursos;$salida" securevault.cliente.aplicacion.ClienteAplicacion
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
