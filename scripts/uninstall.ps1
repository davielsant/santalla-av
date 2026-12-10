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
# Igual que el instalador: siempre en el PowerShell de 64 bits (rutas y registro sin redirección).
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($p in $PSBoundParameters.GetEnumerator()) { if ($p.Value) { $relaunch += "-$($p.Key)" } }
    & (Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe') @relaunch
    exit $LASTEXITCODE
}
$target = Join-Path $env:ProgramFiles "SantallaAV"
# Carpetas donde puede haber quedado el programa: la del servicio registrado, la de la clave de registro (incluida la
# vista de 32 bits, de instalaciones antiguas hechas desde un PowerShell de 32 bits) y la ruta por defecto.
$svcPath = (Get-CimInstance Win32_Service -Filter "Name='SantallaAV'" -ErrorAction SilentlyContinue).PathName
$targets = @($target) + @(
    if ($svcPath) { Split-Path ($svcPath.Trim('"')) }
    foreach ($k in 'HKLM:\SOFTWARE\SantallaAV', 'HKLM:\SOFTWARE\WOW6432Node\SantallaAV') { (Get-ItemProperty $k -ErrorAction SilentlyContinue).InstallDir }
) | Where-Object { $_ -and (Split-Path $_ -Leaf) -eq 'SantallaAV' } | Select-Object -Unique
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
[Environment]::SetEnvironmentVariable("Path", (($path -split ';') | Where-Object { $_ -and $_ -notin $targets }) -join ';', "Machine")
foreach ($t in $targets) {
    foreach ($dir in $t, "$t.new", "$t.old") { if (Test-Path $dir) { Remove-Item $dir -Recurse -Force; "Eliminado: $dir" } }
}
Remove-Item 'HKLM:\SOFTWARE\SantallaAV', 'HKLM:\SOFTWARE\WOW6432Node\SantallaAV' -Recurse -ErrorAction SilentlyContinue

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
