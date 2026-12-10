# AUDIT_V2 — Auditoría integral de Santalla AV (inicio del proyecto de evolución)

Fecha: 2026-12-08 · Base auditada: `237a5ed` (etiqueta de recuperación **`v0.1.0-pre-v2`**, publicada en GitHub)
Alcance: 13 proyectos .NET, 13 484 líneas de C#, 4 archivos de reglas YARA, 3 scripts PowerShell, 72 pruebas,
la instalación real del servicio en este equipo y su `%ProgramData%\SantallaAV`.

## 0. Cómo se hizo

* Compilación limpia (`dotnet build --no-incremental`): **0 avisos, 0 errores**.
* Pruebas con el servicio instalado y en marcha: **3 de 72 fallaban**. La causa estaba en las pruebas, no en el producto:
  * Las pruebas escribían muestras simuladas en `%TEMP%\santalla-tests`.
  * El servicio analiza `%TEMP%` para cualquier tipo de archivo, así que ponía esas muestras en cuarentena y dejaba archivos bloqueados.
  * La regla del producto `Santalla_Lab_Simulated_Malware` detectaba esas muestras, e incluso las reglas compiladas temporales (`.yarc`) que creaban las pruebas.
* **Corregido (commit `0bf0e80`).**
  * Las pruebas usan ahora `.lab\test-runs`.
  * Usan una regla YARA exclusiva de la suite (`Santalla_UnitTest_Marker`), que no se distribuye.
  * Resultado: **72/72 en verde con el servicio en marcha**, sin contaminación de bases ni de la cuarentena reales.
* Revisión manual de:
  * permisos reales de `C:\ProgramData\SantallaAV` (`icacls`);
  * cuenta del servicio, IPC, GUI, CLI, cuarentena, secretos, actualizador, extractor ZIP;
  * resolución de binarios externos y fuentes de firmas.
* Licencias de las fuentes: verificación de los términos vigentes en `COMMERCIAL_FEEDS.md`.

## 1. Hallazgos de seguridad (por gravedad)

| # | Gravedad | Hallazgo | Evidencia | Corrección (Fase A) |
|---|---|---|---|---|
| S1 | **Crítica** | **Escalada local a SYSTEM.** `settings.json` es modificable por cualquier usuario (`BUILTIN\Usuarios:(M)`). Contiene `yara.binDirectory` y `clamAv.binDirectory`, y el servicio (LocalSystem) ejecuta `yara64.exe`/`clamd.exe` desde esa carpeta. Un proceso sin privilegios puede apuntarla a un ejecutable propio. | `icacls C:\ProgramData\SantallaAV\settings.json`; `ToolLocator`/`YaraCli.Locate` | ACL de solo lectura para usuarios, y el servicio solo ejecuta binarios desde carpetas que no pueden escribir usuarios sin privilegios |
| S2 | **Alta** | Las bases de firmas, YARA, comportamiento, operacional (lista blanca, exclusiones) y `clamav\` son modificables por cualquier usuario. Un malware sin privilegios puede ponerse en lista blanca, añadir exclusiones o borrar firmas. | `icacls …\db` → `Usuarios:(M)` | ACL restrictiva. La GUI y la CLI sin privilegios abren las bases en **solo lectura**; los cambios pasan por el servicio |
| S3 | **Alta** | La GUI no es un cliente del servicio: crea su propio `SantallaRuntime` completo con la cuenta del usuario. Siembra reglas, compila YARA, puede arrancar `clamd` y escribe la configuración, la lista blanca y el historial directamente. | `MainWindow.OnLoaded` → `new SantallaRuntime()` | Modo cliente de solo lectura. Las escrituras privilegiadas se hacen por IPC autenticada |
| S4 | Media | La IPC (`SantallaAV.Protection`) no identifica al llamante. Hoy solo expone lecturas, `update` y `scan`, pero cualquier usuario autenticado puede ver los eventos (rutas) de todos los usuarios y pedir que SYSTEM analice archivos que él no puede leer. | `ProtectionIpc.ServeAsync` | Identidad del cliente por la tubería (`RunAsClient`); comprobación de acceso con su identidad; órdenes administrativas solo con token de administrador elevado |
| S5 | Media | `SelfRoots()` excluye del análisis `%LOCALAPPDATA%\SantallaAV`, carpeta escribible por el usuario: un malware podía esconderse allí. | `SantallaPaths.SelfRoots` | Excluir solo las carpetas protegidas por ACL (datos del servicio y programa) |
| S6 | Media | `QuarantineVault.Restore` escribe en cualquier ruta con la identidad del proceso. Como servicio sería una primitiva de escritura arbitraria si se expusiera a usuarios. No valida *junctions*/enlaces en la ruta de destino. | `QuarantineVault.Restore` | Restauración solo para administradores; rechazo de destinos con puntos de reanálisis |
| S7 | Baja | Los registros contienen texto con codificación doble (`cachÃƒÂ©`). | `logs\*.log` | Causa: `ScanOrchestrator.cs` estaba guardado con codificación doble. Corregido (también `TEST_PLAN.md`) |
| S8 | Baja | Los señuelos de ransomware ajenos (cualquier archivo con el prefijo de señuelo) generan una alerta crítica al modificarse en cualquier unidad. Las pruebas que simulan ransomware la disparan en el servicio real. | log del servicio, `.lab\test-runs` | Aceptable (solo alerta). Documentado |

## 2. Clasificación de capacidades

Leyenda:
1. Implementada y comprobada.
2. Implementada, pero sin pruebas suficientes.
3. Parcialmente implementada.
4. Simulada o incompleta.
5. Ausente.
6. Técnicamente inviable sin costos adicionales.
7. Con problemas de licencia o comercialización.

| Área | Capacidad | Clase | Nota |
|---|---|---|---|
| Motor | Hash SHA-256/SHA-1/MD5 en una pasada | 1 | `EngineTests` |
| Motor | Firmas de hash propias + lista negra/blanca | 1 | `ScanIntegrationTests` |
| Motor | YARA 4.6 (CLI por lotes, reglas compiladas) | 1 | Reglas propias y validadas |
| Motor | ClamAV (clamd en proceso separado, INSTREAM) | 1 / **7** | GPL-2.0: ver `COMMERCIALIZATION.md`. Lento con PE grandes (128–254 s / 150 drivers) |
| Motor | Heurística de scripts (33 reglas regex) | 1 | Sin AMSI, sin desofuscación |
| Motor | Heurística PE (13 comprobaciones) | 1 | Sin análisis de importaciones, TLS, overlay detallado ni *rich header* (Fase B) |
| Motor | Authenticode (incrustada y catálogo) | 1 | |
| Motor | ZIP anidado con límites | 1 | ZIP cifrado, RAR y 7z sin inspección propia (solo ClamAV) |
| Motor | Puntuación probabilística, 4 veredictos, corroboración para firmados | 1 | `ScoringTests` |
| Motor | Caché de veredictos invalidada por versión | 1 | |
| Motor | Desempaquetado, emulación | 5 | Fase B: identificación de empaquetadores. La emulación queda fuera de alcance |
| Cuarentena | AES-256-GCM + DPAPI, ACL, verificación, restauración | 1 | Restauración sin validar enlaces (S6) |
| Inteligencia | ClamAV oficial (freshclam) | 1 | |
| Inteligencia | SaneSecurity (17 bases) | 1 / **7** | Licencia por revisar |
| Inteligencia | R-fx | 1 / **7** | GPL-2.0 sobre datos |
| Inteligencia | VirusShare (43,3 M MD5) | 1 / **7** | Hashes exactos, no firmas genéricas; términos por revisar |
| Inteligencia | LOLDrivers | 1 | |
| Inteligencia | YARAify con filtro de licencia por regla | 1 | |
| Inteligencia | YARA-Forge | 2 | Descarga real pendiente |
| Inteligencia | Feodo | 1 | |
| Inteligencia | MalwareBazaar / ThreatFox / URLhaus | 2 / **7** | Sin clave; uso comercial "puede requerir" suscripción |
| Inteligencia | VirusTotal (API pública) | 2 / **7** | Sin clave; la API pública no admite uso en productos comerciales |
| Inteligencia | Pipeline Manager: validación YARA, aprobación humana, paquetes ECDSA, delta, rollback | 1 | `UpdateTests`, `YaraPipelineTests` |
| Protección | Servicio Windows (LocalSystem, autoinicio, reinicio ante fallo) | 2 | Instalado. **Reinicio del equipo sin probar** |
| Protección | Tiempo real (FileSystemWatcher, todas las unidades fijas) | 1 | Modo usuario: actúa tras escribirse el archivo |
| Protección | Procesos (WMI, padre-hijo) | 2 | Puede perder procesos muy breves; ETW en Fase C |
| Protección | Persistencia (Run, Winlogon, tareas, servicios) | 1 | |
| Protección | Manipulación (Defender, UAC, cortafuegos) — solo alerta | 2 | |
| Protección | Ransomware: señuelos + tasa de cambios | 1 | |
| Protección | Red: conexiones a C2 conocidos | 2 | |
| Protección | AMSI | 5 | Fase C |
| Protección | ETW | 5 | Fase C |
| Protección | Escaneo de memoria | 5 | Fase C |
| Protección | Minifiltro de kernel | **6** | Necesita firma de Microsoft mediante cuenta de Partner Center con certificado EV (de pago) |
| Avanzado | Autoenriquecimiento VT/MB | 2 | Sin clave real |
| Avanzado | Generador asistido de reglas YARA | 1 | |
| Avanzado | IOC search/fp, correlación | 2 | Sin pruebas automatizadas |
| ML | Modelo local | 5 | Fase D |
| IA | Protección de herramientas de IA, MCP, modelos, prompt injection | 5 | Fase E |
| Producto | Distribución autocontenida | 1 | 318 MB |
| Producto | Instalador PowerShell | 2 | Sin reparación, actualización con detección de versión, registro ni recuperación |
| Producto | Desinstalador | 2 | **Nunca ejecutado** |
| Producto | Firma Authenticode de ejecutables | **6** | Certificado de pago. Alternativa: SHA-256 publicados + manifiesto firmado |
| Producto | Políticas firmadas | 1 | |
| Producto | Licencias propias offline | 5 | Fase F |
| Producto | Registro en Windows Security Center | **6** | Requiere ser miembro de MVI (acuerdo con Microsoft), además del minifiltro firmado y ELAM |
| GUI | 12 secciones | 2 | Solo hay pruebas automatizadas del panel principal y de congelamiento |
| Seguridad | ACL de ProgramData | **3** | Solo están restringidas la cuarentena y los secretos (S1, S2) |
| Seguridad | IPC autenticada | 3 | S4 |

## 3. Dependencias

| Paquete | Licencia | Comentario |
|---|---|---|
| Microsoft.Data.Sqlite 10.0.15, SQLitePCLRaw 2.1.14 | MIT / Apache-2.0 / dominio público | OK |
| Microsoft.Extensions.Hosting.WindowsServices, System.Management, ProtectedData 10.0.15 | MIT | OK |
| xunit 2.9.3, Test.Sdk 17.14.1 | Apache-2.0 / MIT | Solo desarrollo |
| YARA 4.6 (binarios) | BSD-3-Clause | OK; incluir el aviso de copyright |
| ClamAV 1.5.5 (binarios) | GPL-2.0 | Proceso separado. Para distribuirlo: oferta del código fuente o instalación independiente |

No hay dependencias de pago. No hay telemetría externa.

## 4. Decisiones que se derivan de la auditoría

1. Fase A prioriza S1–S6 sobre cualquier nueva capacidad.
2. El número de firmas deja de ser indicador de calidad: ver `COMMERCIAL_FEEDS.md` y el perfil comercial.
3. Las fuentes de clase 7 se mueven a un perfil "investigación personal" que no está activo en el perfil comercial por defecto.

## 5. Seguimiento

Cada corrección se refleja en este documento con su commit y su prueba.

| Hallazgo | Estado | Commit | Prueba |
|---|---|---|---|
| Contaminación de pruebas | ✅ corregido | `0bf0e80` | 72/72 con el servicio en marcha |
| S1 escalada a SYSTEM vía `binDirectory` | ✅ corregido: binarios solo desde ubicaciones protegidas; ACL de solo lectura | `be2cb69`, `5bd57ea` | `PathSecurityTests`; ACL verificada en la instalación real |
| S2 bases modificables por usuarios | ✅ corregido: ACL `Usuarios:(RX)`, propietario Administradores | `5bd57ea` | Escritura denegada como usuario en la instalación real |
| S3 GUI con runtime completo | ✅ corregido: modo `Client` de solo lectura | `256ade6` | `ServiceChannelTests.Client_runtime_reads_but_cannot_write…`; GUI real en modo cliente |
| S4 IPC sin identidad | ✅ corregido: identidad por token, suplantación para accesos, administrador elevado para órdenes sensibles, verificación del PID del servidor | `256ade6` | `ServiceChannelTests`; `whitelist add` rechazado en la instalación real |
| S5 autoexclusión de `%LOCALAPPDATA%` | ✅ corregido | `be2cb69` | — |
| S6 restauración con enlaces | ✅ corregido (rechazo de *junctions*/UNC/`..`; solo administradores) | `be2cb69`, `256ade6` | `PathSecurityTests` |
| S7 codificación doble | ✅ corregido | `256ade6` | — |
| S8 señuelos ajenos en cualquier unidad | ✅ corregido: solo cuentan dentro de las carpetas protegidas. Además, cierre de alertas revisadas | `a89f942` | `ProtectionTests.Canary_modification…` |
| S9 (nuevo) privacidad: la base operacional (historial, incidentes) es legible por todos los usuarios del equipo | ⏳ pendiente: servirla por IPC filtrada por usuario y restringir su ACL | — | — |
| Licencias de fuentes | ✅ perfil `Commercial`/`PersonalResearch` | `cb0d124` | `LicensingTests` |
| Instalador: actualización, reparación, rollback, registro | ✅ instalación limpia, actualización y desinstalación probadas en VM (Windows 10 1607 y Windows 11); reparación sin ejecutar en real | `5bd57ea`, v0.3.1 | `docs/TEST_RESULTS.md` (laboratorio) |

### Hallazgos del laboratorio de VM (v0.3.1, 2026-12-10)

Encontrados al instalar en máquinas limpias (Windows 10 1607 sin actualizar y Windows 11). En el equipo de desarrollo no se veían porque tenía instalados el runtime de Visual C++ y .NET Framework 4.8.

| Hallazgo | Gravedad | Estado | Prueba |
|---|---|---|---|
| L1 Un fallo de WMI (`System.Management` en .NET 10 carga el `wminet_utils.dll` de .NET Framework; el de 4.6.2, que trae 1607, "does not have all required functions") **detenía el servicio completo** | Alta | ✅ el monitor de procesos se desactiva con aviso y el resto sigue; el PID del servicio se obtiene del gestor de servicios sin WMI; el instalador instala .NET Framework 4.8 desde `prereqs\` (firma de Microsoft comprobada). **Verificado en 1607:** tras instalar 4.8 y reiniciar, el monitor de procesos funciona | `ServiceChannelTests.Service_process_id…`; servicio estable en 1607 |
| L2 `yara64.exe` no arrancaba sin `vcruntime140.dll` (0xC0000135): **0 reglas YARA** | Alta | ✅ el paquete incluye el runtime junto a YARA | YARA activo en las dos VM |
| L3 Con L2, el aislamiento de reglas defectuosas **marcaba todas las reglas como rechazadas** de forma persistente | Alta | ✅ un fallo de la herramienta es error de entorno; las reglas propias rechazadas se reactivan al arrancar | `TechniqueRuleTests.A_yara_process_that_cannot_start…` |
| L4 **Licencias:** en perfil `Commercial` sin activación, clamd cargaba bases oficiales ya presentes en disco (solo se impedía descargarlas) | Alta | ✅ clamd carga solo las bases permitidas (carpeta aparte con enlaces) y se reinicia si el conjunto permitido cambia | `LicensingTests.ClamAv_databases_already_on_disk…`; VM |
| L5 Instalador desde un PowerShell de 32 bits: instalaba en `Program Files (x86)` y escribía el registro redirigido; una instalación nueva fallida decía "se restaura la anterior" y dejaba el servicio reiniciándose | Media | ✅ instalador y desinstalador se relanzan en 64 bits; instalación nueva fallida = servicio detenido; el desinstalador limpia también la ubicación de 32 bits | VM 1607 |
| L6 Detección: códigos de carácter en un array convertidos en bucle (JS) y `certutil` que descarga a `%TEMP%` y lo ejecuta no se detectaban | Media | ✅ decodificación de arrays imprimibles y regla `bat.download_run` | `DeobfuscationTests`; banco de 4 638 archivos sin FP |
| L7 El registro de errores no mostraba la causa interna de las excepciones | Baja | ✅ cadena de causas en el registro | `ServiceChannelTests.Error_logs_include…` |
| L8 **GUI: "SQLite Error 14: unable to open database file"** si se abría con el servicio detenido o arrancando. SQLite borra `-wal`/`-shm` al cerrar y un usuario sin escritura no puede recrearlos (visto por el usuario en 1607) | Alta | ✅ el servicio conserva `-wal`/`-shm` (`SQLITE_FCNTL_PERSIST_WAL`); la GUI espera al servicio con un mensaje claro y la CLI explica el error en lugar de cerrarse con un fallo no controlado | `ServiceChannelTests.Wal_files_survive…` (falla sin la corrección); VM 1607: servicio detenido → cliente sin elevar abre y muestra "DESACTIVADA" |
| L9 **Instalador: falso éxito.** `Invoke-Retry` devolvía texto además de `$false`, que PowerShell evalúa como verdadero: si la carpeta del programa estaba bloqueada, la actualización no se aplicaba y el instalador decía "instalado" | Alta | ✅ la función solo devuelve `$true`/`$false`; comprobación final obligatoria de la carpeta instalada contra el manifiesto nuevo | VM 1607: con la carpeta bloqueada, ahora el instalador da error; tras liberarla, "715 archivos coinciden" |
| L10 `publish.ps1`: `Compress-Archive` omitió sin error un archivo abierto por otro proceso (`clambc.exe`); el instalador lo detectó por el manifiesto | Media | ✅ el ZIP se comprueba contra el manifiesto y se repite si falta algo; el mensaje de error del instalador nombra el archivo (antes decía "p. ej. t") | Publicación 0.3.1 |
