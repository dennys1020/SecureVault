param(
    [string]$Jdk = 'C:\Program Files\Java\jdk1.8.0_202',
    [string]$Maven
)

$ErrorActionPreference = 'Stop'
$Jdk = (Resolve-Path -LiteralPath $Jdk).Path
$java = Join-Path $Jdk 'bin\java.exe'
$compilador = Join-Path $Jdk 'bin\javac.exe'
$javafx = Join-Path $Jdk 'jre\lib\ext\jfxrt.jar'
if (!(Test-Path -LiteralPath $compilador) -or
        !(Test-Path -LiteralPath $javafx)) {
    throw 'Indica la carpeta de un JDK 8 con JavaFX mediante -Jdk.'
}

if ([string]::IsNullOrWhiteSpace($Maven)) {
    $comando = Get-Command mvn.cmd -CommandType Application -ErrorAction SilentlyContinue |
        Select-Object -First 1
    if ($comando) {
        $Maven = $comando.Source
    } else {
        $instalaciones = Join-Path $env:LOCALAPPDATA 'Programs\apache-maven-*'
        $Maven = Get-ChildItem -Path $instalaciones -Directory -ErrorAction SilentlyContinue |
            Sort-Object Name -Descending |
            ForEach-Object { Join-Path $_.FullName 'bin\mvn.cmd' } |
            Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } |
            Select-Object -First 1
    }
}
if (!$Maven -or !(Test-Path -LiteralPath $Maven -PathType Leaf)) {
    throw 'Indica la ruta a mvn.cmd mediante -Maven o agrega Maven al PATH.'
}
$Maven = (Resolve-Path -LiteralPath $Maven).Path

$javaHomeAnterior = $env:JAVA_HOME
$variablesTemporales = @()
$jarTemporal = $null
Push-Location -LiteralPath $PSScriptRoot
try {
    $env:JAVA_HOME = $Jdk
    $target = Join-Path $PSScriptRoot 'target'
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    $salida = Join-Path $target 'compilacion-cliente'
    foreach ($ruta in $target, $salida) {
        $directorio = Get-Item -LiteralPath $ruta -ErrorAction SilentlyContinue
        if ($directorio -and ($directorio.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw 'La carpeta de compilación debe estar dentro del proyecto.'
        }
    }
    $rutaBloqueo = Join-Path $target 'compilacion-cliente.lock'
    try {
        $bloqueo = [IO.File]::Open($rutaBloqueo, 'OpenOrCreate', 'ReadWrite', 'None')
    } catch [IO.IOException] {
        throw 'Ya se está preparando otra copia del cliente. Vuelve a ejecutar el script cuando abra.'
    }
    try {
        & $Maven "-Dsecurevault.buildDirectory=$salida" -q clean package
        if ($LASTEXITCODE -ne 0) {
            throw "Maven no pudo compilar el cliente (código $LASTEXITCODE)."
        }
        $jar = Join-Path $salida 'securevault-cliente-1.0-SNAPSHOT.jar'
        $nombreTemporal = 'securevault-cliente-' + [guid]::NewGuid().ToString('N') + '.jar'
        $jarTemporal = Join-Path ([IO.Path]::GetTempPath()) $nombreTemporal
        Copy-Item -LiteralPath $jar -Destination $jarTemporal
    } finally {
        $bloqueo.Dispose()
    }

    foreach ($variable in 'SV_CLIENTE_CA', 'SV_PROXY_HOST', 'SV_PROXY_PUERTO') {
        if (![Environment]::GetEnvironmentVariable($variable, 'Process')) {
            $valor = [Environment]::GetEnvironmentVariable($variable, 'User')
            if ($valor) {
                [Environment]::SetEnvironmentVariable($variable, $valor, 'Process')
                $variablesTemporales += $variable
            }
        }
    }

    $logs = Join-Path $PSScriptRoot 'logs'
    New-Item -ItemType Directory -Force -Path $logs | Out-Null
    $opcionesJvm = @(
        "-Dprism.order=sw"
        "-XX:ErrorFile=$(Join-Path $logs 'hs_err_pid%p.log')"
        "-XX:ReplayDataFile=$(Join-Path $logs 'replay_pid%p.log')"
    )
    & $java @opcionesJvm -jar $jarTemporal
    if ($LASTEXITCODE -ne 0) {
        throw "El cliente terminó con código $LASTEXITCODE."
    }
} finally {
    foreach ($variable in $variablesTemporales) {
        [Environment]::SetEnvironmentVariable($variable, $null, 'Process')
    }
    if ($jarTemporal -and (Test-Path -LiteralPath $jarTemporal -PathType Leaf)) {
        Remove-Item -LiteralPath $jarTemporal -ErrorAction SilentlyContinue
    }
    $env:JAVA_HOME = $javaHomeAnterior
    Pop-Location
}
