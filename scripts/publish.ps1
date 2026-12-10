<#
.SYNOPSIS
  Genera la distribución de Santalla AV (autocontenida, win-x64) en dist\SantallaAV y un ZIP.
  Incluye GUI, CLI, servicio, reglas propias, binarios de YARA y ClamAV (sin bases: cada equipo las descarga)
  y los avisos de licencia de terceros. No requiere privilegios.
#>
param(
    [string]$Configuration = "Release",
    [string]$Out = (Join-Path $PSScriptRoot "..\dist\SantallaAV")
)
$ErrorActionPreference = 'Stop'
$root = Resolve-Path (Join-Path $PSScriptRoot "..")
$dotnet = Join-Path $env:LOCALAPPDATA "Microsoft\dotnet\dotnet.exe"
if (-not (Test-Path $dotnet)) { $dotnet = "dotnet" }
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'

if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
New-Item -ItemType Directory -Force $Out | Out-Null
$Out = (Resolve-Path $Out).Path

foreach ($p in 'src\Santalla.App', 'src\Santalla.Cli', 'src\Santalla.Service') {
    & $dotnet publish (Join-Path $root $p) -c $Configuration -r win-x64 --self-contained true -o $Out -nologo -v q -p:DebugType=none `
        -p:ContinuousIntegrationBuild=true
    if ($LASTEXITCODE -ne 0) { throw "Falló la publicación de $p" }
}

# Herramientas de terceros: solo binarios (las bases de firmas las descarga cada equipo con freshclam).
$tools = Join-Path $root "tools"
New-Item -ItemType Directory -Force (Join-Path $Out "tools\yara"), (Join-Path $Out "tools\clamav") | Out-Null
Copy-Item (Join-Path $tools "yara\*.exe") (Join-Path $Out "tools\yara")
$clam = Get-ChildItem (Join-Path $tools "clamav") -Directory | Where-Object Name -like 'clamav-*' | Select-Object -First 1
# Sin símbolos de depuración, librerías estáticas ni cabeceras de desarrollo (≈800 MB que no se usan).
Copy-Item (Join-Path $clam.FullName "*") (Join-Path $Out "tools\clamav") -Recurse -Exclude '*.cvd', '*.cld', '*.pdb', '*.lib', '*.h', '*.exp'
Get-ChildItem (Join-Path $Out "tools\clamav") -Directory | Where-Object Name -in 'include', 'lib' | Remove-Item -Recurse -Force
# YARA para Windows necesita vcruntime140.dll, que no viene con Windows (sin él no arranca: 0xC0000135). Se copia junto
# a YARA (despliegue local permitido por la licencia de redistribución de Visual C++) desde el paquete de ClamAV.
Copy-Item (Join-Path $clam.FullName "vcruntime140.dll"), (Join-Path $clam.FullName "vcruntime140_1.dll") (Join-Path $Out "tools\yara")

# Requisito opcional: instalador sin conexión de .NET Framework 4.8 (Microsoft, redistribuible). Si está en
# tools\prereqs, el paquete lo incluye y install.ps1 lo instala en equipos con una versión anterior (Windows 10 1607).
$fx = Get-ChildItem (Join-Path $tools "prereqs") -Filter 'ndp48*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($fx) {
    New-Item -ItemType Directory -Force (Join-Path $Out "prereqs") | Out-Null
    Copy-Item $fx.FullName (Join-Path $Out "prereqs")
}

# Avisos de licencia.
$lic = New-Item -ItemType Directory -Force (Join-Path $Out "licenses")
Copy-Item (Join-Path $root "docs\LICENSES.md") $lic
Set-Content (Join-Path $lic "YARA-NOTICE.txt") "YARA (c) VirusTotal - BSD 3-Clause License. https://github.com/VirusTotal/yara/blob/master/COPYING"
Set-Content (Join-Path $lic "VCRUNTIME-NOTICE.txt") "tools\yara\vcruntime140*.dll: Microsoft Visual C++ Runtime (c) Microsoft Corporation. Archivos redistribuibles según los términos de licencia de Microsoft Visual Studio (distribución con la aplicación, sin modificar)."
Set-Content (Join-Path $lic "ClamAV-NOTICE.txt") "ClamAV (c) Cisco Systems - GNU GPL v2. Código fuente: https://github.com/Cisco-Talos/clamav . Se distribuye sin modificar y se ejecuta como proceso independiente."
Copy-Item (Join-Path $PSScriptRoot "install.ps1"), (Join-Path $PSScriptRoot "uninstall.ps1") $Out
Copy-Item (Join-Path $root "docs\COMMERCIAL_FEEDS.md") $lic

# Manifiesto de integridad: SHA-256 de cada archivo. El instalador lo verifica antes y después de copiar, la reparación
# lo usa para detectar archivos alterados y el servicio lo comprueba al arrancar. No es una firma de editor: ver
# docs/COMMERCIALIZATION.md (firma de código).
$version = ([xml](Get-Content (Join-Path $root "Directory.Build.props"))).Project.PropertyGroup.Version
$files = Get-ChildItem $Out -Recurse -File | Where-Object Name -ne 'manifest.json' | ForEach-Object {
    [ordered]@{ path = $_.FullName.Substring($Out.Length + 1); sha256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(); size = $_.Length }
}
[ordered]@{ product = "Santalla AV"; version = $version; files = @($files) } | ConvertTo-Json -Depth 4 |
    Set-Content (Join-Path $Out "manifest.json") -Encoding UTF8

$zip = "$Out.zip"
# Compress-Archive omite sin error un archivo que otro proceso tiene abierto (p. ej. el análisis en tiempo real): el ZIP
# se comprueba contra el manifiesto y se repite si falta algo.
Add-Type -AssemblyName System.IO.Compression.FileSystem
$expected = @($files | ForEach-Object { $_.path }) + 'manifest.json'
for ($attempt = 1; ; $attempt++) {
    if (Test-Path $zip) { Remove-Item $zip }
    Compress-Archive -Path (Join-Path $Out "*") -DestinationPath $zip
    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    $entries = @($archive.Entries | ForEach-Object { $_.FullName.Replace('/', '\') })
    $archive.Dispose()
    $missing = @($expected | Where-Object { $_ -notin $entries })
    if ($missing.Count -eq 0) { break }
    if ($attempt -ge 3) { throw "El ZIP no contiene $($missing.Count) archivos del manifiesto (p. ej. $($missing[0]))" }
    "ZIP incompleto ($($missing.Count) archivos, p. ej. $($missing[0])): se repite"
    Start-Sleep 5
}
# Hashes publicables (para comprobar la descarga sin certificado de editor).
$sums = "$Out-SHA256SUMS.txt"
@("$((Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant())  $(Split-Path $zip -Leaf)",
  "$((Get-FileHash (Join-Path $Out 'manifest.json') -Algorithm SHA256).Hash.ToLowerInvariant())  manifest.json") | Set-Content $sums -Encoding ASCII
$size = (Get-ChildItem $Out -Recurse | Measure-Object Length -Sum).Sum / 1MB
"Distribución ${version}: $Out ($([int]$size) MB, $(@($files).Count) archivos) · ZIP: $zip · hashes: $sums"
