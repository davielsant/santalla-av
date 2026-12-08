# Plan de pruebas — Santalla AV

Regla de oro: **nunca se usa malware real en equipos de producción.** El corpus de este equipo es
inofensivo (EICAR, marcador simulado, scripts que no se ejecutan, binarios legítimos de Windows).
Las muestras reales solo pueden analizarse en una VM de laboratorio aislada (sin red de la empresa,
instantáneas, sin carpetas compartidas con el host).

## 1. Automatizadas (xUnit) — `dotnet test`

| Área | Archivo | Qué se verifica |
|---|---|---|
| Hash | `EngineTests` | SHA-256/SHA-1/MD5 con vectores conocidos |
| Puntuación | `ScoringTests` | VT 0 detecciones ≠ Seguro; 1 motor ≠ Malicioso; heurística limitada a Sospechoso; firma válida no anula detección fuerte; lista blanca gana; refuerzo de señales independientes; análisis incompleto → Desconocido |
| YARA | `EngineTests`, `YaraPipelineTests` | Parseo de salida de yara64 4.6 (metadatos `clave =valor`), validación sintáctica, rechazo por rendimiento, rechazo por falso positivo en corpus benigno, aprobación humana obligatoria, aislamiento de una regla corrupta |
| ClamAV | `EngineTests` | Protocolo clamd (respuestas OK/FOUND/ERROR), fecha de cabecera CVD |
| Heurística | `EngineTests` | Download cradle de PowerShell, ofuscación con acentos graves, script administrativo NO marcado, PE con sección UPX y doble extensión |
| Authenticode | `EngineTests` | Binario de Windows firmado por catálogo = confianza; PE firmado y alterado = `sig.tampered` |
| ZIP | `EngineTests`, `ScanIntegrationTests` | Path traversal, bomba de compresión, detección dentro de ZIP y propagación al contenedor |
| Extremo a extremo | `ScanIntegrationTests` | Análisis sin Internet, lista negra/blanca, caché e invalidación al cambiar reglas, exclusiones, cuarentena automática y restauración |
| Cuarentena | `QuarantineTests` | Ida y vuelta multibloque (3 MiB), contenido no legible en el blob, detección de manipulación, no sobrescribir al restaurar, eliminación definitiva |
| Inteligencia | `IntelTests` | Parsers de VirusTotal, Feodo, MalwareBazaar, ThreatFox, URLhaus, YARAify (filtro de licencia/TLP), deduplicación y fusión de confianza, falso positivo no reactivable, caché VT sin red, cuotas, política de envío |
| Actualizaciones | `UpdateTests` | Paquete completo + delta firmados, revocación, rollback manual y automático, paquete alterado, firmado con otra clave, downgrade, reglas de terceros distribuidas compiladas sin texto |

Requisitos: `tools\yara` presente (lo usa el motor real). ClamAV **no** es necesario para la suite.

## 2. Laboratorio manual (CLI) — `tests\lab\build-lab.ps1`

```powershell
powershell -ExecutionPolicy Bypass -File tests\lab\build-lab.ps1 -Out .lab\samples
$env:SANTALLA_HOME = "$PWD\.lab\client"
santalla clamav start
santalla scan .lab\samples --all --no-reputation
```

Resultado esperado (verificado el 2026-12-07):

| Muestra | Esperado | Obtenido |
|---|---|---|
| `malicious-sim\lab-sample.bin` | Malicioso (YARA) | Malicioso 100 |
| `malicious-sim\nested.zip` (marcador dentro) | Malicioso (miembro + contenedor) | Malicioso 100 |
| `malicious-sim\eicar.com` | Detectado | **Lo elimina Microsoft Defender** al crearse (coexistencia correcta). ClamAV detecta EICAR enviado desde memoria por INSTREAM: `Eicar-Test-Signature FOUND` |
| `suspicious\downloader.ps1` | Sospechoso/Malicioso | Malicioso 78 (heurística + YARA) |
| `suspicious\wipe-backups.bat` | Sospechoso | Sospechoso 60 |
| `suspicious\defender-off.ps1` | Sospechoso | Sospechoso 40 |
| `suspicious\README_DECRYPT.txt` | Sospechoso | Sospechoso 35 |
| `benign\notepad.exe`, `calc.exe` | Seguro (firma de catálogo) | Seguro |
| `benign\notas.txt` | Seguro | Seguro |
| `benign\backup-admin.ps1` | No malicioso | Desconocido (script sin firma ni reputación) |
| `benign\unsigned-tool.exe` | No malicioso | Desconocido |

## 3. Falsos positivos y rendimiento (medido 2026-12-07, i/o local, 1 885 reglas YARA + 3,64 M firmas ClamAV)

| Conjunto | Archivos | Falsos positivos | Tiempo |
|---|---|---|---|
| `C:\Windows\System32\drivers` | 760 | 0 | 15 s |
| `C:\Program Files\Common Files` | 282 | 0 | 6 s |
| Primer análisis combinado (perfil del cliente) | 1 053 | 0 | 299 s (ver problemas conocidos) |

Desglose por motor (drivers): Authenticode 5,7 s · YARA 4,9 s · PE 0,8 s · hash 0,2 s. **Corrección:** el
"ClamAV 1,7 s" medido entonces era erróneo: clamd estaba detenido y el motor no analizó. Medición correcta
(clamscan, 150 drivers / 96 MB): solo oficiales 128–254 s según caché. A/B limpio (2026-12-08, dos carpetas de
bases, orden A-B-B-A): oficiales 3 628 215 firmas 142/128 s; con no oficiales 3 686 963 firmas 143/135 s; 0 FP.
Ver PROJECT_STATUS, problema conocido 3.
Memoria: CLI/GUI â‰ˆ 140 MB; clamd â‰ˆ 960 MB con las bases oficiales completas.

## 4. Pipeline de inteligencia (Manager) — verificado con datos reales

1. `intel fetch`: Feodo 5 IOC (caducados por antigüedad, correcto); YARAify 1 977 reglas aceptadas,
   129 rechazadas por licencia no comercial/sin derivados o TLP:AMBER.
2. `intel validate-yara` (3 000 archivos benignos de Windows + corpus de laboratorio, 197 s):
   1 881 validadas, 12 rechazadas por sintaxis/rendimiento, **79 rechazadas por falsos positivos**
   (una regla coincidía con 1 080 archivos de Windows), 5 bloqueadas por Defender (ver problemas conocidos).
3. `intel approve --all-validated --by …` (solo en laboratorio; en producción revisar regla a regla).
4. `intel package --publish` → paquete firmado de 0,9 MB, delta automático.
5. Cliente: `update check` â†’ 1 885 reglas activas en 1 s; sin detecciones de Defender.
6. Comprobado también: rollback automático cuando la verificación posterior falla.

## 5. Fases 2–4 (automatizadas, `ProtectionTests`, `FeedTests`, `YaraPipelineTests`, `UpdateTests`)

| Área | Qué se verifica |
|---|---|
| Tiempo real | Un archivo malicioso nuevo en una carpeta vigilada se pone en cuarentena en segundos; uno benigno no genera eventos |
| Procesos | Office â†’ PowerShell codificado supera el umbral; un script administrativo no |
| Persistencia | Línea base sin alertas; solo las entradas nuevas generan evento y análisis del ejecutable |
| Ransomware | Modificar un señuelo produce alerta crítica; cambiar un archivo normal no |
| Red | Lectura de la tabla TCP con PID propietario |
| IPC | Estado del host por la tubería; órdenes no permitidas rechazadas |
| Enriquecimiento | Solo se promueve un hash con â‰¥15 motores o umbral VT + MalwareBazaar |
| Listas masivas | Fragmentos ordenados, fusión con deduplicación, búsqueda; peso fuerte solo en ejecutables; firma válida rebaja |
| LOLDrivers | Malicioso â†’ Malicioso; vulnerable â†’ Sospechoso |
| YARA-Forge | Imports, reglas privadas dependientes, filtro de licencias NC |
| Planificador | Respeta intervalos, aísla fallos de una fuente |
| Secretos | DPAPI de equipo y compatibilidad con el formato anterior de usuario |
| Generador de reglas | Cadenas comunes exclusivas, texto escapado, regla validada contra laboratorio |
| Políticas | `policy.json` firmado se fusiona, se revierte con rollback y no admite claves |

Resultado: **68/68 pruebas en verde** (2026-12-08).

### Manual (laboratorio, 2026-12-07)

* `feeds update --force`: ClamAV no oficiales 31 bases; VirusShare 512 listas â†’ 43,3 M MD5 en 21 min; LOLDrivers 2 333 drivers. Total 47 026 377 firmas locales.
* Falsos positivos de VirusShare en 5 `.Wdf` de Windows → corregido (ver INTEL_SOURCES); reanálisis: 0 FP en 1 042 archivos legítimos.
* `MiscreantPunch099-Low.ldb` multiplicaba ×12 el tiempo de ClamAV → movida al perfil "all".
* `santalla protect` + `santalla service status` por la tubería: correcto tras corregir la ACL y el JSON de una línea.
* `scripts\publish.ps1`: distribución autocontenida de 318 MB que ejecuta `santalla status` sin el SDK.
* `scripts\install.ps1` (2026-12-08, con UAC): servicio `SantallaAV` en ejecución como LocalSystem, inicio automático;
  freshclam descargó las bases oficiales (3,64 M firmas) y el servicio arrancó clamd; `santalla service status` por la
  tubería: vigila C:\ y D:\ completos, 9 señuelos en Documentos/Escritorio/Imágenes del usuario, 5 monitores activos.
  Detectó y puso en cuarentena en tiempo real las muestras simuladas que crea la suite de pruebas.
  Problemas encontrados y corregidos: como SYSTEM los señuelos iban al perfil de SYSTEM (0 creados); la prueba de IPC
  hablaba con el servicio real; señuelos de otras sesiones disparaban alertas al crearse o borrarse.
* Ruido conocido: cada PowerShell con `-EncodedCommand` (p. ej. herramientas de desarrollo) genera un aviso
  "Proceso sospechoso" (solo alerta, sin acción).

## 6. Pendiente de probar (no afirmado como funcional)

* Arranque automático del servicio tras reiniciar el equipo (instalación verificada; reinicio no probado).
* Varios usuarios en el mismo equipo y carpetas redirigidas a OneDrive (cubierto por pruebas unitarias, no en real).
* Consultas reales a VirusTotal (no hay API key configurada; probado solo con respuestas de ejemplo y caché).
* MalwareBazaar/ThreatFox/URLhaus con Auth-Key real (parsers probados con datos de ejemplo).
* Envío de archivos a VirusTotal (`vt submit`): implementado y protegido por política, sin prueba real.
* GUI: arranque, carga de motores y panel principal verificados; el resto de pantallas sin prueba automatizada de interfaz.
* Análisis completo de un disco entero; consumo sostenido en equipos lentos.
* Ejecución sin privilegios de administrador vs. con privilegios (ACL de cuarentena con SYSTEM+Administradores).
