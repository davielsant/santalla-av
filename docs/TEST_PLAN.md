# Plan de pruebas â€” Santalla AV

Regla de oro: **nunca se usa malware real en equipos de producciÃ³n.** El corpus de este equipo es
inofensivo (EICAR, marcador simulado, scripts que no se ejecutan, binarios legÃ­timos de Windows).
Las muestras reales solo pueden analizarse en una VM de laboratorio aislada (sin red de la empresa,
instantÃ¡neas, sin carpetas compartidas con el host).

## 1. Automatizadas (xUnit) â€” `dotnet test`

| Ãrea | Archivo | QuÃ© se verifica |
|---|---|---|
| Hash | `EngineTests` | SHA-256/SHA-1/MD5 con vectores conocidos |
| PuntuaciÃ³n | `ScoringTests` | VT 0 detecciones â‰  Seguro; 1 motor â‰  Malicioso; heurÃ­stica limitada a Sospechoso; firma vÃ¡lida no anula detecciÃ³n fuerte; lista blanca gana; refuerzo de seÃ±ales independientes; anÃ¡lisis incompleto â†’ Desconocido |
| YARA | `EngineTests`, `YaraPipelineTests` | Parseo de salida de yara64 4.6 (metadatos `clave =valor`), validaciÃ³n sintÃ¡ctica, rechazo por rendimiento, rechazo por falso positivo en corpus benigno, aprobaciÃ³n humana obligatoria, aislamiento de una regla corrupta |
| ClamAV | `EngineTests` | Protocolo clamd (respuestas OK/FOUND/ERROR), fecha de cabecera CVD |
| HeurÃ­stica | `EngineTests` | Download cradle de PowerShell, ofuscaciÃ³n con acentos graves, script administrativo NO marcado, PE con secciÃ³n UPX y doble extensiÃ³n |
| Authenticode | `EngineTests` | Binario de Windows firmado por catÃ¡logo = confianza; PE firmado y alterado = `sig.tampered` |
| ZIP | `EngineTests`, `ScanIntegrationTests` | Path traversal, bomba de compresiÃ³n, detecciÃ³n dentro de ZIP y propagaciÃ³n al contenedor |
| Extremo a extremo | `ScanIntegrationTests` | AnÃ¡lisis sin Internet, lista negra/blanca, cachÃ© e invalidaciÃ³n al cambiar reglas, exclusiones, cuarentena automÃ¡tica y restauraciÃ³n |
| Cuarentena | `QuarantineTests` | Ida y vuelta multibloque (3 MiB), contenido no legible en el blob, detecciÃ³n de manipulaciÃ³n, no sobrescribir al restaurar, eliminaciÃ³n definitiva |
| Inteligencia | `IntelTests` | Parsers de VirusTotal, Feodo, MalwareBazaar, ThreatFox, URLhaus, YARAify (filtro de licencia/TLP), deduplicaciÃ³n y fusiÃ³n de confianza, falso positivo no reactivable, cachÃ© VT sin red, cuotas, polÃ­tica de envÃ­o |
| Actualizaciones | `UpdateTests` | Paquete completo + delta firmados, revocaciÃ³n, rollback manual y automÃ¡tico, paquete alterado, firmado con otra clave, downgrade, reglas de terceros distribuidas compiladas sin texto |

Requisitos: `tools\yara` presente (lo usa el motor real). ClamAV **no** es necesario para la suite.

## 2. Laboratorio manual (CLI) â€” `tests\lab\build-lab.ps1`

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
| `suspicious\downloader.ps1` | Sospechoso/Malicioso | Malicioso 78 (heurÃ­stica + YARA) |
| `suspicious\wipe-backups.bat` | Sospechoso | Sospechoso 60 |
| `suspicious\defender-off.ps1` | Sospechoso | Sospechoso 40 |
| `suspicious\README_DECRYPT.txt` | Sospechoso | Sospechoso 35 |
| `benign\notepad.exe`, `calc.exe` | Seguro (firma de catÃ¡logo) | Seguro |
| `benign\notas.txt` | Seguro | Seguro |
| `benign\backup-admin.ps1` | No malicioso | Desconocido (script sin firma ni reputaciÃ³n) |
| `benign\unsigned-tool.exe` | No malicioso | Desconocido |

## 3. Falsos positivos y rendimiento (medido 2026-12-07, i/o local, 1 885 reglas YARA + 3,64 M firmas ClamAV)

| Conjunto | Archivos | Falsos positivos | Tiempo |
|---|---|---|---|
| `C:\Windows\System32\drivers` | 760 | 0 | 15 s |
| `C:\Program Files\Common Files` | 282 | 0 | 6 s |
| Primer anÃ¡lisis combinado (perfil del cliente) | 1 053 | 0 | 299 s (ver problemas conocidos) |

Desglose por motor (drivers): Authenticode 5,7 s Â· YARA 4,9 s Â· PE 0,8 s Â· hash 0,2 s. **CorrecciÃ³n:** el
"ClamAV 1,7 s" medido entonces era errÃ³neo: clamd estaba detenido y el motor no analizÃ³. MediciÃ³n correcta
(clamscan, 150 drivers / 96 MB): solo oficiales 128â€“254 s segÃºn cachÃ©. A/B limpio (2026-12-08, dos carpetas de
bases, orden A-B-B-A): oficiales 3 628 215 firmas 142/128 s; con no oficiales 3 686 963 firmas 143/135 s; 0 FP.
Ver PROJECT_STATUS, problema conocido 3.
Memoria: CLI/GUI â‰ˆ 140 MB; clamd â‰ˆ 960 MB con las bases oficiales completas.

## 4. Pipeline de inteligencia (Manager) â€” verificado con datos reales

1. `intel fetch`: Feodo 5 IOC (caducados por antigÃ¼edad, correcto); YARAify 1 977 reglas aceptadas,
   129 rechazadas por licencia no comercial/sin derivados o TLP:AMBER.
2. `intel validate-yara` (3 000 archivos benignos de Windows + corpus de laboratorio, 197 s):
   1 881 validadas, 12 rechazadas por sintaxis/rendimiento, **79 rechazadas por falsos positivos**
   (una regla coincidÃ­a con 1 080 archivos de Windows), 5 bloqueadas por Defender (ver problemas conocidos).
3. `intel approve --all-validated --by â€¦` (solo en laboratorio; en producciÃ³n revisar regla a regla).
4. `intel package --publish` â†’ paquete firmado de 0,9 MB, delta automÃ¡tico.
5. Cliente: `update check` â†’ 1 885 reglas activas en 1 s; sin detecciones de Defender.
6. Comprobado tambiÃ©n: rollback automÃ¡tico cuando la verificaciÃ³n posterior falla.

## 5. Fases 2â€“4 (automatizadas, `ProtectionTests`, `FeedTests`, `YaraPipelineTests`, `UpdateTests`)

| Ãrea | QuÃ© se verifica |
|---|---|
| Tiempo real | Un archivo malicioso nuevo en una carpeta vigilada se pone en cuarentena en segundos; uno benigno no genera eventos |
| Procesos | Office â†’ PowerShell codificado supera el umbral; un script administrativo no |
| Persistencia | LÃ­nea base sin alertas; solo las entradas nuevas generan evento y anÃ¡lisis del ejecutable |
| Ransomware | Modificar un seÃ±uelo produce alerta crÃ­tica; cambiar un archivo normal no |
| Red | Lectura de la tabla TCP con PID propietario |
| IPC | Estado del host por la tuberÃ­a; Ã³rdenes no permitidas rechazadas |
| Enriquecimiento | Solo se promueve un hash con â‰¥15 motores o umbral VT + MalwareBazaar |
| Listas masivas | Fragmentos ordenados, fusiÃ³n con deduplicaciÃ³n, bÃºsqueda; peso fuerte solo en ejecutables; firma vÃ¡lida rebaja |
| LOLDrivers | Malicioso â†’ Malicioso; vulnerable â†’ Sospechoso |
| YARA-Forge | Imports, reglas privadas dependientes, filtro de licencias NC |
| Planificador | Respeta intervalos, aÃ­sla fallos de una fuente |
| Secretos | DPAPI de equipo y compatibilidad con el formato anterior de usuario |
| Generador de reglas | Cadenas comunes exclusivas, texto escapado, regla validada contra laboratorio |
| PolÃ­ticas | `policy.json` firmado se fusiona, se revierte con rollback y no admite claves |

Resultado: **68/68 pruebas en verde** (2026-12-08).

### Manual (laboratorio, 2026-12-07)

* `feeds update --force`: ClamAV no oficiales 31 bases; VirusShare 512 listas â†’ 43,3 M MD5 en 21 min; LOLDrivers 2 333 drivers. Total 47 026 377 firmas locales.
* Falsos positivos de VirusShare en 5 `.Wdf` de Windows â†’ corregido (ver INTEL_SOURCES); reanÃ¡lisis: 0 FP en 1 042 archivos legÃ­timos.
* `MiscreantPunch099-Low.ldb` multiplicaba Ã—12 el tiempo de ClamAV â†’ movida al perfil "all".
* `santalla protect` + `santalla service status` por la tuberÃ­a: correcto tras corregir la ACL y el JSON de una lÃ­nea.
* `scripts\publish.ps1`: distribuciÃ³n autocontenida de 318 MB que ejecuta `santalla status` sin el SDK.
* `scripts\install.ps1` (2026-12-08, con UAC): servicio `SantallaAV` en ejecuciÃ³n como LocalSystem, inicio automÃ¡tico;
  freshclam descargÃ³ las bases oficiales (3,64 M firmas) y el servicio arrancÃ³ clamd; `santalla service status` por la
  tuberÃ­a: vigila C:\ y D:\ completos, 9 seÃ±uelos en Documentos/Escritorio/ImÃ¡genes del usuario, 5 monitores activos.
  DetectÃ³ y puso en cuarentena en tiempo real las muestras simuladas que crea la suite de pruebas.
  Problemas encontrados y corregidos: como SYSTEM los seÃ±uelos iban al perfil de SYSTEM (0 creados); la prueba de IPC
  hablaba con el servicio real; seÃ±uelos de otras sesiones disparaban alertas al crearse o borrarse.
* Ruido conocido: cada PowerShell con `-EncodedCommand` (p. ej. herramientas de desarrollo) genera un aviso
  "Proceso sospechoso" (solo alerta, sin acciÃ³n).

## 6. Pendiente de probar (no afirmado como funcional)

* Arranque automÃ¡tico del servicio tras reiniciar el equipo (instalaciÃ³n verificada; reinicio no probado).
* Varios usuarios en el mismo equipo y carpetas redirigidas a OneDrive (cubierto por pruebas unitarias, no en real).
* Consultas reales a VirusTotal (no hay API key configurada; probado solo con respuestas de ejemplo y cachÃ©).
* MalwareBazaar/ThreatFox/URLhaus con Auth-Key real (parsers probados con datos de ejemplo).
* EnvÃ­o de archivos a VirusTotal (`vt submit`): implementado y protegido por polÃ­tica, sin prueba real.
* GUI: arranque, carga de motores y panel principal verificados; el resto de pantallas sin prueba automatizada de interfaz.
* AnÃ¡lisis completo de un disco entero; consumo sostenido en equipos lentos.
* EjecuciÃ³n sin privilegios de administrador vs. con privilegios (ACL de cuarentena con SYSTEM+Administradores).
