# Santalla AV

Antivirus para Windows 10/11 (x64) con motor de detección local, inteligencia de amenazas gratuita
y conexión opcional con VirusTotal. **Fase 1 (MVP): análisis bajo demanda.** La protección en
tiempo real llegará en la fase 2 (ver [PROJECT_STATUS.md](PROJECT_STATUS.md)).

* Motores locales (funcionan sin Internet): firmas de hash, YARA (propias + comunitarias validadas),
  ClamAV (`clamd`, 3,6 M de firmas oficiales), heurística PE y de scripts, verificación Authenticode.
* Clasificación en 4 estados — Seguro, Sospechoso, Malicioso, Desconocido — con puntuación explicada.
* Cuarentena cifrada (AES-256-GCM + DPAPI) con restauración controlada.
* Threat Intelligence Manager: adquisición (abuse.ch, YARAify), validación de reglas contra corpus
  benigno, aprobación humana y paquetes de actualización firmados (ECDSA) con delta y rollback.
* Interfaz WPF (12 secciones + panel de inteligencia) y CLI `santalla`.

Documentación: [arquitectura](docs/ARCHITECTURE.md) · [licencias](docs/LICENSES.md) ·
[VirusTotal](docs/VIRUSTOTAL.md) · [fuentes de inteligencia](docs/INTEL_SOURCES.md) · [base de detección y auditoría](docs/BASE_DE_DETECCION.md) ·
[plan de pruebas](docs/TEST_PLAN.md).

## Requisitos de desarrollo (todos gratuitos)

| Herramienta | Versión | Dónde |
|---|---|---|
| .NET SDK | 10.0 | `%LOCALAPPDATA%\Microsoft\dotnet` (instalado con `dotnet-install.ps1`) |
| YARA | 4.6.0 win64 | `tools\yara\` (GitHub VirusTotal/yara) |
| ClamAV | 1.5.5 win x64 | `tools\clamav\` (GitHub Cisco-Talos/clamav) |

`tools\` no se versiona. Los ejecutables buscan `tools\yara` y `tools\clamav` subiendo desde su
carpeta, o en las rutas indicadas en `settings.json` (`yara.binDirectory`, `clamAv.binDirectory`).

## Compilar y probar

```powershell
$env:PATH = "$env:LOCALAPPDATA\Microsoft\dotnet;$env:PATH"
dotnet build Santalla.sln
dotnet test tests\Santalla.Tests
```

## Uso rápido (CLI)

```powershell
$santalla = "src\Santalla.Cli\bin\Debug\net10.0-windows\santalla.exe"
& $santalla clamav update        # firmas oficiales de ClamAV (máx. 1 vez/hora)
& $santalla status
& $santalla scan                 # análisis rápido
& $santalla scan C:\Users\me\Downloads --quarantine
& $santalla quarantine list
```

GUI: `src\Santalla.App\bin\Debug\net10.0-windows\SantallaAV.exe`.

Los datos se guardan en `%ProgramData%\SantallaAV` (o `%LOCALAPPDATA%\SantallaAV` sin privilegios);
`SANTALLA_HOME` o `--home <dir>` usan otro directorio (útil para laboratorio y para el Manager).

## Seguridad y coexistencia

* No desactiva ni modifica Microsoft Defender ni instala controladores.
* Nunca borra archivos automáticamente; la acción máxima es la cuarentena reversible.
* Nunca envía archivos a servicios externos sin política explícita y confirmación por archivo.
* API keys cifradas con DPAPI; paquetes de inteligencia verificados con firma digital.
