#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Desinstala Santalla AV. Por defecto conserva %ProgramData%\SantallaAV (cuarentena, historial, firmas);
  con -RemoveData también lo elimina (irreversible: los archivos en cuarentena se pierden).
#>
param([switch]$RemoveData)
$ErrorActionPreference = 'Stop'
$target = Join-Path $env:ProgramFiles "SantallaAV"
$data = Join-Path $env:ProgramData "SantallaAV"

if (Get-Service SantallaAV -ErrorAction SilentlyContinue) {
    Stop-Service SantallaAV -Force -ErrorAction SilentlyContinue
    sc.exe delete SantallaAV | Out-Null
}
Get-Process SantallaAV, santalla, SantallaService, clamd -ErrorAction SilentlyContinue | Stop-Process -Force

# Señuelos anti-ransomware creados por el servicio en las carpetas de los usuarios.
Get-ChildItem C:\Users -Directory -ErrorAction SilentlyContinue | ForEach-Object {
    # Incluye carpetas redirigidas a OneDrive (OneDrive\Documents, "OneDrive - Empresa"\Desktop, …).
    $bases = @($_.FullName) + @(Get-ChildItem $_.FullName -Directory -Filter 'OneDrive*' -ErrorAction SilentlyContinue | ForEach-Object FullName)
    foreach ($base in $bases) {
        foreach ($sub in 'Documents', 'Desktop', 'Pictures', 'Documentos', 'Escritorio', 'Imágenes') {
            Get-ChildItem (Join-Path $base $sub) -Force -Filter '!0000_santalla_*' -ErrorAction SilentlyContinue | Remove-Item -Force
        }
    }
}

Remove-Item (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) "Santalla AV.lnk") -ErrorAction SilentlyContinue
$path = [Environment]::GetEnvironmentVariable("Path", "Machine")
[Environment]::SetEnvironmentVariable("Path", (($path -split ';') | Where-Object { $_ -and $_ -ne $target }) -join ';', "Machine")
if (Test-Path $target) { Remove-Item $target -Recurse -Force }
if ($RemoveData -and (Test-Path $data)) { Remove-Item $data -Recurse -Force }
"Santalla AV desinstalado.$(if (-not $RemoveData) { " Datos conservados en $data." })"
