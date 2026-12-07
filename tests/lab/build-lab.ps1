<#
.SYNOPSIS
  Genera el corpus de laboratorio de Santalla AV. TODAS las muestras son inofensivas:
  EICAR (estándar de prueba), un marcador simulado, scripts con patrones sospechosos que no
  se ejecutan, y archivos benignos. Nunca se usa malware real en equipos de producción.

  Los patrones se construyen en tiempo de ejecución (cadenas invertidas) para que este script
  no sea detectado por los antivirus.

.PARAMETER Out
  Carpeta de salida (se crea vacía).
#>
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
function Rev([string]$s) { -join $s.ToCharArray()[($s.Length - 1)..0] }
function Write-Bytes($path, [byte[]]$bytes) { [IO.File]::WriteAllBytes($path, $bytes) }
function Write-Text($path, [string]$text) { [IO.File]::WriteAllText($path, $text, (New-Object Text.UTF8Encoding($false))) }

if (Test-Path $Out) { Remove-Item $Out -Recurse -Force }
$mal = New-Item -ItemType Directory -Force (Join-Path $Out 'malicious-sim')
$sus = New-Item -ItemType Directory -Force (Join-Path $Out 'suspicious')
$ben = New-Item -ItemType Directory -Force (Join-Path $Out 'benign')

# --- Simulaciones maliciosas (inofensivas) ---
$eicar = Rev '*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\4[PA@%P!O5X'
Write-Text (Join-Path $mal 'eicar.com') $eicar
$marker = Rev 'a9c3f7-ERAWLAM-DETALUMIS-BAL-ALLATNAS'
Write-Text (Join-Path $mal 'lab-sample.bin') "cabecera $marker cola"
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
$zipPath = Join-Path $mal 'nested.zip'
$zip = [IO.Compression.ZipFile]::Open($zipPath, 'Create')
$entry = $zip.CreateEntry('docs/factura.dat'); $w = New-Object IO.StreamWriter($entry.Open()); $w.Write($marker); $w.Dispose()
$entry = $zip.CreateEntry('readme.txt'); $w = New-Object IO.StreamWriter($entry.Open()); $w.Write('contenido benigno'); $w.Dispose()
$zip.Dispose()

# --- Sospechosos: patrones que la heurística debe marcar (no se ejecutan) ---
$cradle = (Rev ")'1sp.a/tset.elpmaxe//:ptth'(gnirtSdaolnwoD.)tneilCbeW.teN tcejbO-weN( XEI") + "`r`n" + '-WindowStyle Hidden -ExecutionPolicy Bypass'
Write-Text (Join-Path $sus 'downloader.ps1') $cradle
Write-Text (Join-Path $sus 'wipe-backups.bat') ((Rev 'teiuq/ lla/ swodahs eteled nimdassv') + "`r`n" + (Rev 'on delbaneyrevocer }tluafed{ tes/ tidedcb'))
Write-Text (Join-Path $sus 'defender-off.ps1') (Rev 'eurt$ gnirotinoMemitlaeRelbasiD- ecnereferPpM-teS')
$ransomNote = Rev 'xxx/noino.xxx :roT .nioctib ni yap ,yek noitpyrced eht teg oT .detpyrcne neeb evah selif ruoY'
Write-Text (Join-Path $sus 'README_DECRYPT.txt') $ransomNote

# --- Benignos ---
Write-Text (Join-Path $ben 'notas.txt') 'Lista de la compra: pan, leche, café.'
Write-Text (Join-Path $ben 'backup-admin.ps1') "Get-ChildItem C:\Logs -Recurse | Where-Object LastWriteTime -lt (Get-Date).AddDays(-30) | Remove-Item -WhatIf"
Copy-Item (Join-Path $env:WINDIR 'System32\notepad.exe') (Join-Path $ben 'notepad.exe')
Copy-Item (Join-Path $env:WINDIR 'System32\calc.exe') (Join-Path $ben 'calc.exe')
$unsigned = [byte[]](Get-Content (Join-Path $env:WINDIR 'System32\notepad.exe') -Encoding Byte -TotalCount 8192)
Write-Bytes (Join-Path $ben 'unsigned-tool.exe') $unsigned

Get-ChildItem $Out -Recurse -File | Select-Object @{n='Archivo';e={$_.FullName.Substring($Out.Length + 1)}}, Length
