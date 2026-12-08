param(
    [string]$Jdk = ''
)

$ErrorActionPreference = 'Stop'

function Buscar-Jdk {
    $candidatos = @($env:JAVA_HOME, 'C:\Program Files\Java\jdk1.8.0_202')
    $javac = Get-Command javac -ErrorAction SilentlyContinue
    if ($null -ne $javac) {
        $candidatos += Split-Path (Split-Path $javac.Source -Parent) -Parent
    }
    $candidatos | Where-Object { $_ -and (Test-Path -LiteralPath (Join-Path $_ 'bin\javac.exe')) } | Select-Object -First 1
}

if (!$Jdk) {
    $Jdk = Buscar-Jdk
}
$compilador = Join-Path "$Jdk" 'bin\javac.exe'
$java = Join-Path "$Jdk" 'bin\java.exe'
if (!$Jdk -or !(Test-Path -LiteralPath $compilador)) {
    throw 'No se encontró un JDK 8. Indica su carpeta con -Jdk o define JAVA_HOME.'
}

Push-Location -LiteralPath $PSScriptRoot
try {
    $salida = Join-Path $PSScriptRoot 'out'
    New-Item -ItemType Directory -Force -Path $salida | Out-Null
    $fuentes = (Get-ChildItem -Path 'src', '..\SecureVault-Comun\src' -Recurse -Filter '*.java').FullName
    & $compilador -encoding UTF-8 -d $salida $fuentes
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    & $java -cp $salida securevault.consola.ProxyAplicacion
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
