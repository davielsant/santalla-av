#Requires -RunAsAdministrator
<#
.SYNOPSIS
  Instala, actualiza o repara Santalla AV.

.DESCRIPTION
  * Instalación limpia y actualización: detecta la versión instalada (HKLM\SOFTWARE\SantallaAV), verifica el paquete
    contra manifest.json (SHA-256 de cada archivo), copia a una carpeta de preparación y la intercambia con la
    instalada. Si el servicio no arranca con la versión nueva, se restaura la anterior.
  * Reparación (-Repair): vuelve a copiar solo los archivos que no coinciden con el manifiesto y reaplica permisos,
    servicio y accesos directos.
  * Recuperación: si una instalación anterior se interrumpió (estado "Installing"), se repite completa.
  * Permisos: programa y datos solo modificables por SYSTEM y Administradores (los usuarios leen); la cuarentena y las
    credenciales solo para SYSTEM y Administradores. Propietario de los datos: Administradores.
  * Registro de cada ejecución en %ProgramData%\SantallaAV\logs\install-*.log.
  No desactiva ni modifica Microsoft Defender ni instala controladores.

.PARAMETER Profile
  Perfil de uso para instalaciones nuevas: Commercial (por defecto; solo fuentes con uso comercial permitido) o
  PersonalResearch (uso personal no comercial). Las actualizaciones conservan el perfil existente.
#>
param(
    [string]$Source = $PSScriptRoot,
    [string]$Target = (Join-Path $env:ProgramFiles "SantallaAV"),
    [switch]$Repair,
    [ValidateSet('Commercial', 'PersonalResearch')][string]$Profile = 'Commercial',
    [switch]$SkipPrerequisites
)
$ErrorActionPreference = 'Stop'
# Desde un PowerShell de 32 bits (p. ej. una consola remota de 32 bits) $env:ProgramFiles apunta a "Program Files (x86)"
# y el registro se redirige: se vuelve a lanzar en el PowerShell de 64 bits con los mismos parámetros.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    $relaunch = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
    foreach ($p in $PSBoundParameters.GetEnumerator()) {
        if ($p.Value -is [switch]) { if ($p.Value) { $relaunch += "-$($p.Key)" } }
        else { $relaunch += "-$($p.Key)", $p.Value }
    }
    & $ps64 @relaunch
    exit $LASTEXITCODE
}
$data = Join-Path $env:ProgramData "SantallaAV"
$regKey = 'HKLM:\SOFTWARE\SantallaAV'
$logDir = Join-Path $data "logs"
New-Item -ItemType Directory -Force $logDir | Out-Null
$log = Join-Path $logDir ("install-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))
Start-Transcript -Path $log -Append | Out-Null
trap {
    "ERROR en la instalación: $($_.Exception.Message) ($($_.InvocationInfo.PositionMessage))"
    # Nunca dejar el equipo sin protección: si hay una instalación utilizable, se vuelve a arrancar el servicio.
    if (-not $noRestart -and (Get-Service SantallaAV -ErrorAction SilentlyContinue) -and (Test-Path (Join-Path $Target "SantallaService.exe"))) {
        Start-Service SantallaAV -ErrorAction SilentlyContinue
        "Servicio SantallaAV: $((Get-Service SantallaAV).Status) (instalación anterior)"
    }
    "Registro: $log"
    Stop-Transcript | Out-Null
    exit 1
}

# Reintenta una operación de archivos: el propio Defender, el indexador o una ventana del Explorador pueden mantener
# abierto un archivo unos segundos después de detener los procesos de Santalla.
# Devuelve SOLO $true/$false: cualquier otra salida en la canalización convertiría un fallo en un valor "verdadero"
# (pasó en 0.3.1: una actualización no se aplicó y el instalador informó de éxito).
function Invoke-Retry([scriptblock]$Action, [int]$Tries = 15) {
    for ($i = 1; $i -le $Tries; $i++) {
        try { & $Action | Out-Null; return $true }
        catch { if ($i -eq $Tries) { Write-Host "Reintentos agotados: $($_.Exception.Message)"; return $false }; Start-Sleep 2 }
    }
}

function Read-Manifest([string]$dir) {
    $m = Join-Path $dir "manifest.json"
    if (-not (Test-Path $m)) { throw "Falta manifest.json en ${dir}: paquete incompleto o no generado con publish.ps1" }
    Get-Content $m -Raw | ConvertFrom-Json
}

# Devuelve las rutas relativas cuyos archivos faltan o no coinciden con el manifiesto.
function Test-Files($manifest, [string]$dir) {
    @($manifest.files | Where-Object {
        $f = Join-Path $dir $_.path
        -not (Test-Path $f) -or (Get-FileHash $f -Algorithm SHA256).Hash.ToLowerInvariant() -ne $_.sha256
    } | ForEach-Object path)
}

function Stop-Santalla {
    if (Get-Service SantallaAV -ErrorAction SilentlyContinue) { Stop-Service SantallaAV -Force -ErrorAction SilentlyContinue }
    $running = Get-Process SantallaAV, santalla, SantallaService, clamd, freshclam -ErrorAction SilentlyContinue
    $running | Stop-Process -Force -ErrorAction SilentlyContinue
    # Stop-Process no espera: sin esto la copia falla con archivos aún bloqueados.
    $running | Wait-Process -Timeout 30 -ErrorAction SilentlyContinue
}

function Set-Acls {
    # Programa: solo lectura para usuarios; propietario Administradores (el propietario puede cambiar la ACL).
    icacls $Target /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    icacls $Target /setowner "*S-1-5-32-544" /T /C /Q | Out-Null
    # Datos: los usuarios solo leen (la GUI y la CLI abren las bases en solo lectura y piden los cambios al servicio).
    New-Item -ItemType Directory -Force $data | Out-Null
    icacls $data /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    # Archivos creados por versiones anteriores con la cuenta del usuario: se retira su propiedad y sus ACE explícitas.
    icacls $data /setowner "*S-1-5-32-544" /T /C /Q | Out-Null
    # La cuarentena y las credenciales nunca pasan por un estado heredado (legible por usuarios).
    Get-ChildItem $data -Force | Where-Object Name -notin 'quarantine', 'secrets' |
        ForEach-Object { icacls $_.FullName /reset /T /C /Q | Out-Null }
    foreach ($private in 'quarantine', 'secrets') {
        $p = Join-Path $data $private
        New-Item -ItemType Directory -Force $p | Out-Null
        icacls $p /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    }
}

function Register-Service {
    $exe = Join-Path $Target "SantallaService.exe"
    if (-not (Get-Service SantallaAV -ErrorAction SilentlyContinue)) {
        New-Service -Name SantallaAV -BinaryPathName "`"$exe`"" -DisplayName "Santalla AV" -StartupType Automatic `
            -Description "Protección en tiempo real y actualización de firmas de Santalla AV" | Out-Null
    }
    sc.exe config SantallaAV start= auto binPath= "`"$exe`"" | Out-Null
    # Reinicio ante fallo (también si termina con código de error sin bloquearse) y arranque diferido no: protección
    # desde el inicio de sesión.
    sc.exe failure SantallaAV reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
    sc.exe failureflag SantallaAV 1 | Out-Null
    # LocalSystem con privilegios mínimos: leer y aislar archivos de todos los usuarios (Backup/Restore), terminar
    # procesos maliciosos (Debug), comprobar accesos con la identidad del cliente (Impersonate), auditoría WMI.
    sc.exe privs SantallaAV "SeBackupPrivilege/SeRestorePrivilege/SeDebugPrivilege/SeImpersonatePrivilege/SeChangeNotifyPrivilege/SeCreateGlobalPrivilege/SeIncreaseQuotaPrivilege/SeAssignPrimaryTokenPrivilege/SeSecurityPrivilege/SeAuditPrivilege" | Out-Null
}

function Set-Shortcuts {
    $shell = New-Object -ComObject WScript.Shell
    $lnk = $shell.CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonPrograms')) "Santalla AV.lnk"))
    $lnk.TargetPath = Join-Path $Target "SantallaAV.exe"
    $lnk.WorkingDirectory = $Target
    $lnk.Save()
    $path = [Environment]::GetEnvironmentVariable("Path", "Machine")
    if (($path -split ';') -notcontains $Target) { [Environment]::SetEnvironmentVariable("Path", "$path;$Target", "Machine") }
}

# Requisito: .NET Framework 4.8. El monitor de procesos usa WMI, y WMI desde .NET 10 carga wminet_utils.dll de .NET
# Framework: con versiones anteriores (p. ej. 4.6.2 de Windows 10 1607 sin actualizar) ese monitor no funciona; el resto
# de la protección sí. Si el paquete incluye el instalador sin conexión de Microsoft (prereqs\ndp48*.exe), se instala.
function Install-Prerequisites {
    $release = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
    if ($release -ge 528040) { ".NET Framework: 4.8 o posterior (release $release)"; return }
    $fx = Get-ChildItem (Join-Path $Source 'prereqs') -Filter 'ndp48*.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($SkipPrerequisites -or -not $fx) {
        "AVISO: .NET Framework 4.8 no está instalado (release $release): el monitor de procesos no estará disponible hasta instalarlo."
        return
    }
    $sig = Get-AuthenticodeSignature $fx.FullName
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "El instalador de .NET Framework del paquete no tiene una firma válida de Microsoft ($($sig.Status))"
    }
    "Instalando .NET Framework 4.8 (release actual $release)…"
    $p = Start-Process $fx.FullName -ArgumentList '/q', '/norestart' -Wait -PassThru
    switch ($p.ExitCode) {
        0 { ".NET Framework 4.8 instalado." }
        { $_ -in 1641, 3010 } { ".NET Framework 4.8 instalado; requiere reiniciar el equipo."; $script:rebootNeeded = $true }
        default { "AVISO: el instalador de .NET Framework 4.8 terminó con el código $($p.ExitCode); el monitor de procesos no estará disponible." }
    }
}

function Wait-Running([int]$seconds) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if ((Get-Service SantallaAV).Status -eq 'Running') { Start-Sleep 5; if ((Get-Service SantallaAV).Status -eq 'Running') { return $true } }
        Start-Sleep 1
    }
    return $false
}

# ---------------------------------------------------------------- inicio
$manifest = Read-Manifest $Source
$installed = Get-ItemProperty $regKey -ErrorAction SilentlyContinue
"Santalla AV $($manifest.version) · origen $Source · destino $Target"
if ($installed) { "Instalación previa: versión $($installed.Version), estado $($installed.State)" }

$bad = @(Test-Files $manifest $Source)
if ($bad.Count -gt 0) { throw "El paquete está dañado o fue modificado ($($bad.Count) archivos no coinciden con el manifiesto, p. ej. $($bad[0]))" }
"Paquete verificado: $(@($manifest.files).Count) archivos coinciden con manifest.json"

if ($Repair) {
    if (-not (Test-Path $Target)) { throw "No hay instalación que reparar en $Target" }
    $broken = @(Test-Files $manifest $Target)
    "Reparación: $($broken.Count) archivos dañados o ausentes"
    Stop-Santalla
    foreach ($rel in $broken) {
        $dst = Join-Path $Target $rel
        New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
        Copy-Item (Join-Path $Source $rel) $dst -Force
    }
    Set-Acls
    Register-Service
    Set-Shortcuts
    Start-Service SantallaAV
    if (-not (Wait-Running 60)) { throw "El servicio no arranca tras la reparación" }
    Set-ItemProperty $regKey -Name State -Value 'Installed'
    "Reparación completada. Servicio: $((Get-Service SantallaAV).Status)"
    Stop-Transcript | Out-Null
    exit 0
}

$rebootNeeded = $false
Install-Prerequisites

if ($installed.State -eq 'Installing') { "Se detectó una instalación interrumpida: se repite completa." }
if (-not (Test-Path $regKey)) { New-Item $regKey | Out-Null }
Set-ItemProperty $regKey -Name State -Value 'Installing'

# Preparación: la versión nueva se copia y verifica antes de tocar la instalada.
$staging = "$Target.new"
$backup = "$Target.old"
if (Test-Path $staging) { Remove-Item $staging -Recurse -Force }
New-Item -ItemType Directory -Force $staging | Out-Null
Copy-Item (Join-Path $Source "*") $staging -Recurse -Force -Exclude 'install.ps1'
Copy-Item (Join-Path $Source "install.ps1") $staging -Force
$bad = @(Test-Files $manifest $staging)
if ($bad.Count -gt 0) { throw "La copia de preparación no coincide con el manifiesto ($($bad.Count) archivos)" }

Stop-Santalla
if (Test-Path $backup) { Invoke-Retry { Remove-Item $backup -Recurse -Force -ErrorAction Stop } | Out-Null }
$swapped = -not (Test-Path $Target) -or (Invoke-Retry { Rename-Item $Target $backup -ErrorAction Stop })
if ($swapped) {
    if (-not (Invoke-Retry { Rename-Item $staging $Target -ErrorAction Stop })) {
        # Restaurar la instalación anterior antes de abandonar.
        if (Test-Path $backup) { Rename-Item $backup $Target }
        throw "No se pudo colocar la versión nueva en $Target"
    }
}
else {
    # La carpeta sigue bloqueada por otro proceso: se copian los archivos encima y se verifica contra el manifiesto.
    "No se pudo intercambiar la carpeta del programa (bloqueada); se actualiza copiando los archivos encima."
    if (-not (Invoke-Retry { Copy-Item (Join-Path $staging "*") $Target -Recurse -Force -ErrorAction Stop })) { throw "No se pudieron copiar los archivos nuevos" }
    Remove-Item $staging -Recurse -Force -ErrorAction SilentlyContinue
}
# Comprobación final, sea cual sea el camino: lo instalado debe ser exactamente el paquete nuevo.
$bad = @(Test-Files $manifest $Target)
if ($bad.Count -gt 0) { throw "La instalación no coincide con el paquete: $($bad.Count) archivos distintos (p. ej. $($bad[0]))" }
"Programa verificado: $(@($manifest.files).Count) archivos coinciden con el paquete."

# Configuración inicial (solo instalaciones nuevas): perfil de uso. Las existentes conservan su configuración.
$settings = Join-Path $data "settings.json"
if (-not (Test-Path $settings)) {
    New-Item -ItemType Directory -Force $data | Out-Null
    @{ licensing = @{ profile = $Profile; userOptIn = @() } } | ConvertTo-Json -Depth 3 | Set-Content $settings -Encoding UTF8
    "Configuración inicial: perfil de uso $Profile"
}

Set-Acls
Register-Service
Set-Shortcuts
Start-Service SantallaAV
if (-not (Wait-Running 90)) {
    Stop-Santalla
    if (Test-Path $backup) {
        "El servicio no arranca con la versión nueva: se restaura la anterior."
        Remove-Item $Target -Recurse -Force
        Rename-Item $backup $Target
        Start-Service SantallaAV -ErrorAction SilentlyContinue
        Set-ItemProperty $regKey -Name State -Value 'Installed'
        throw "Actualización revertida: el servicio no arrancó (ver registros en $logDir)"
    }
    # Instalación nueva sin versión anterior: el servicio queda detenido (no en un bucle de reinicios) y el estado
    # "Installing" hace que la próxima ejecución repita la instalación completa.
    Set-Service SantallaAV -StartupType Manual
    $noRestart = $true
    throw "La instalación nueva no arranca: el servicio queda detenido (ver registros en $logDir)"
}
if (Test-Path $backup) { Remove-Item $backup -Recurse -Force -ErrorAction SilentlyContinue }

Set-ItemProperty $regKey -Name Version -Value $manifest.version
Set-ItemProperty $regKey -Name InstallDir -Value $Target
Set-ItemProperty $regKey -Name DataDir -Value $data
Set-ItemProperty $regKey -Name InstalledAt -Value (Get-Date -Format o)
Set-ItemProperty $regKey -Name State -Value 'Installed'

"Santalla AV $($manifest.version) instalado en $Target. Servicio: $((Get-Service SantallaAV).Status). Datos: $data"
"Permisos: programa y datos de solo lectura para usuarios; cuarentena y credenciales solo SYSTEM/Administradores."
"Windows puede mostrar un aviso de editor desconocido: los ejecutables no llevan firma Authenticode (ver docs/COMMERCIALIZATION.md)."
if ($rebootNeeded) { "REINICIE el equipo para completar .NET Framework 4.8: el monitor de procesos se activará tras el reinicio." }
Stop-Transcript | Out-Null
