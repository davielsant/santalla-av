#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Instala Santalla AV: copia los archivos a Program Files, prepara %ProgramData%\SantallaAV con permisos,
  registra el servicio "SantallaAV" (inicio automático, reinicio ante fallos) y crea accesos directos.
  No desactiva ni modifica Microsoft Defender ni instala controladores.
#>
param(
    [string]$Source = $PSScriptRoot,
    [string]$Target = (Join-Path $env:ProgramFiles "SantallaAV")
)
$ErrorActionPreference = 'Stop'
$data = Join-Path $env:ProgramData "SantallaAV"

if (Get-Service SantallaAV -ErrorAction SilentlyContinue) {
    Stop-Service SantallaAV -Force -ErrorAction SilentlyContinue
}
$running = Get-Process SantallaAV, santalla, SantallaService, clamd, freshclam -ErrorAction SilentlyContinue
$running | Stop-Process -Force -ErrorAction SilentlyContinue
# Stop-Process no espera: sin esto la copia falla con archivos aún bloqueados (p. ej. una GUI congelada).
$running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
trap { "ERROR en la instalación: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage))"; exit 1 }

New-Item -ItemType Directory -Force $Target | Out-Null
Copy-Item (Join-Path $Source "*") $Target -Recurse -Force -Exclude 'install.ps1'

# Programa: solo lectura para usuarios (los binarios no deben poder sustituirse sin privilegios).
icacls $Target /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null

# Datos: SYSTEM y Administradores control total; Usuarios modificación (la GUI escribe configuración e
# historial). La cuarentena y los secretos aplican su propia ACL restringida al crearse.
New-Item -ItemType Directory -Force $data | Out-Null
icacls $data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)M" | Out-Null

$exe = Join-Path $Target "SantallaService.exe"
if (-not (Get-Service SantallaAV -ErrorAction SilentlyContinue)) {
    New-Service -Name SantallaAV -BinaryPathName "`"$exe`"" -DisplayName "Santalla AV" -StartupType Automatic `
        -Description "Protección en tiempo real y actualización de firmas de Santalla AV" | Out-Null
}
sc.exe failure SantallaAV reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
Start-Service SantallaAV

$shell = New-Object -ComObject WScript.Shell
$lnk = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonPrograms')) "Santalla AV.lnk"))
$lnk.TargetPath = Join-Path $Target "SantallaAV.exe"
$lnk.WorkingDirectory = $Target
$lnk.Save()

# Ruta de la CLI en el PATH del sistema.
$path = [Environment]::GetEnvironmentVariable("Path", "Machine")
if ($path -notlike "*$Target*") { [Environment]::SetEnvironmentVariable("Path", "$path;$Target", "Machine") }

"Santalla AV instalado en $Target. Servicio: $((Get-Service SantallaAV).Status). Datos: $data"
"Primera descarga de firmas en segundo plano (ClamAV, SaneSecurity, VirusShare ~2 GB, LOLDrivers…)."
