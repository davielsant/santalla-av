#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Desinstala Santalla AV.

.DESCRIPTION
  Detiene y elimina el servicio, borra el programa, los accesos directos, la entrada del PATH, los señuelos
  anti-ransomware y la clave de registro. Los datos (%ProgramData%\SantallaAV) se tratan así:
  * por defecto se conservan todos (cuarentena, historial, configuración, firmas), para reinstalar sin perder nada;
  * -RemoveSignatures borra solo las bases descargadas (se vuelven a descargar) y conserva cuarentena e historial;
  * -RemoveData borra todo. Es irreversible: los archivos en cuarentena se pierden. Pide confirmación salvo -Force.
#>
param([switch]$RemoveData, [switch]$RemoveSignatures, [switch]$Force)
$ErrorActionPreference = 'Stop'
$target = Join-Path $env:ProgramFiles "SantallaAV"
$data = Join-Path $env:ProgramData "SantallaAV"
$log = Join-Path $env:TEMP ("santalla-uninstall-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
Start-Transcript -Path $log | Out-Null
trap { "ERROR en la desinstalación: $($_.Exception.Message)"; "Registro: $log"; Stop-Transcript | Out-Null; exit 1 }

if ($RemoveData -and -not $Force) {
    $n = (Get-ChildItem (Join-Path $data "quarantine") -Filter *.sqf -ErrorAction SilentlyContinue | Measure-Object).Count
    $answer = Read-Host "Se borrarán TODOS los datos, incluidos $n archivo(s) en cuarentena (irreversible). Escriba SI para continuar"
    if ($answer -ne 'SI') { "Cancelado: no se ha desinstalado nada."; Stop-Transcript | Out-Null; exit 2 }
}

if (Get-Service SantallaAV -ErrorAction SilentlyContinue) {
    Stop-Service SantallaAV -Force -ErrorAction SilentlyContinue
    sc.exe delete SantallaAV | Out-Null
}
$running = Get-Process SantallaAV, santalla, SantallaService, clamd, freshclam -ErrorAction SilentlyContinue
$running | Stop-Process -Force -ErrorAction SilentlyContinue
$running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue

# Señuelos anti-ransomware creados por el servicio en las carpetas de los usuarios.
$removed = 0
Get-ChildItem C:\Users -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    # Incluye carpetas redirigidas a OneDrive (OneDrive\Documents, "OneDrive - Empresa"\Desktop, …).
    $bases = @($_.FullName) + @(Get-ChildItem $_.FullName -Directory -Filter 'OneDrive*' -ErrorAction SilentlyContinue | ForEach-Object FullName)
    foreach ($base in $bases) {
        foreach ($sub in 'Documents', 'Desktop', 'Pictures', 'Documentos', 'Escritorio', 'Imágenes') {
            Get-ChildItem (Join-Path $base $sub) -Force -Filter '!0000_santalla_*' -ErrorAction SilentlyContinue |
                ForEach-Object { Remove-Item $_.FullName -Force; $removed++ }
        }
    }
}
"Señuelos retirados: $removed"

Remove-Item (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) "Santalla AV.lnk") -ErrorAction SilentlyContinue
$path = [Environment]::GetEnvironmentVariable("Path", "Machine")
[Environment]::SetEnvironmentVariable("Path", (($path -split ';') | Where-Object { $_ -and $_ -ne $target }) -join ';', "Machine")
foreach ($dir in $target, "$target.new", "$target.old") { if (Test-Path $dir) { Remove-Item $dir -Recurse -Force } }
Remove-Item 'HKLM:\SOFTWARE\SantallaAV' -Recurse -ErrorAction SilentlyContinue

if ($RemoveData) {
    if (Test-Path $data) { Remove-Item $data -Recurse -Force }
    "Datos eliminados."
}
elseif ($RemoveSignatures) {
    foreach ($sub in 'clamav', 'hashsets', 'feeds', 'tmp') {
        $p = Join-Path $data $sub
        if (Test-Path $p) { Remove-Item $p -Recurse -Force }
    }
    "Bases de firmas eliminadas; cuarentena, historial y configuración conservados en $data."
}
else {
    "Datos conservados en $data (cuarentena, historial, configuración y firmas)."
}
"Santalla AV desinstalado. Registro: $log"
Stop-Transcript | Out-Null
