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

foreach ($p in 'src\Santalla.App', 'src\Santalla.Cli', 'src\Santalla.Service') {
    & $dotnet publish (Join-Path $root $p) -c $Configuration -r win-x64 --self-contained true -o $Out -nologo -v q -p:DebugType=none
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

# Avisos de licencia.
$lic = New-Item -ItemType Directory -Force (Join-Path $Out "licenses")
Copy-Item (Join-Path $root "docs\LICENSES.md") $lic
Set-Content (Join-Path $lic "YARA-NOTICE.txt") "YARA (c) VirusTotal - BSD 3-Clause License. https://github.com/VirusTotal/yara/blob/master/COPYING"
Set-Content (Join-Path $lic "ClamAV-NOTICE.txt") "ClamAV (c) Cisco Systems - GNU GPL v2. Código fuente: https://github.com/Cisco-Talos/clamav . Se distribuye sin modificar y se ejecuta como proceso independiente."
Copy-Item (Join-Path $PSScriptRoot "install.ps1"), (Join-Path $PSScriptRoot "uninstall.ps1") $Out

$zip = "$Out.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive -Path (Join-Path $Out "*") -DestinationPath $zip
$size = (Get-ChildItem $Out -Recurse | Measure-Object Length -Sum).Sum / 1MB
"Distribución: $Out ($([int]$size) MB) · ZIP: $zip"
