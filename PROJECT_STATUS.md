# PROJECT_STATUS — Santalla AV

Última actualización: 2026-12-10 · Versión **0.3.1** · Proyecto de evolución V2: **Fases A y B completadas** y validadas en VM (Windows 10 1607 y Windows 11) · siguiente: Fase C (ETW, AMSI, memoria) · 113 pruebas en verde

Documentos del proyecto V2:
* [docs/AUDIT_V2.md](docs/AUDIT_V2.md): auditoría y seguimiento de hallazgos.
* [docs/COMMERCIAL_FEEDS.md](docs/COMMERCIAL_FEEDS.md): licencias de las fuentes.
* [docs/COMMERCIALIZATION.md](docs/COMMERCIALIZATION.md): componentes, GPL, firma, monetización.
* [docs/TEST_RESULTS.md](docs/TEST_RESULTS.md): resultados reales.
* Punto de recuperación previo: etiqueta `v0.1.0-pre-v2`.

## Proyecto V2 — hoja de ruta

| Fase | Contenido | Estado |
|---|---|---|
| A — Auditoría y seguridad | Auditoría integral; ACL de ProgramData; servicio como único escritor; IPC autenticada; binarios confiables; instalador con actualización, reparación y rollback; integridad; perfil de licencias | ✅ (instalación, actualización y desinstalación probadas en VM) |
| B — Motor de detección | PE avanzado, empaquetadores, scripts, documentos, YARA propias, correlación de evidencias, perfiles de rendimiento | ✅ (sin desempaquetado de capas internas; ver detalle) |
| C — Protección moderna | ETW, AMSI, memoria, inyección, ransomware, persistencia | ⏳ |
| D — ML local | ML.NET, características, modelos, evaluación de FP | ⏳ |
| E — Protección IA | MCP, agentes, plugins, modelos, prompt injection, cadena de suministro | ⏳ |
| F — Producto | Instalador final, licencias offline, interfaz, documentación comercial, paquete | ⏳ |

## Fase B — detalle

| Tarea | Estado | Evidencia |
|---|---|---|
| PE: exportaciones, TLS, Rich, checksum, recursos, coherencia de tamaños; 28 comprobaciones | ✅ | `EngineTests`; banco |
| Identificación de compresores, protectores, instaladores y empaquetadores de intérprete | ✅ | `Packer_detector_…` |
| Correlación: síntomas de empaquetado y capacidades por importaciones cuentan como una sola evidencia | ✅ | Banco: de 18 a 2 falsos positivos (0 maliciosos) en ≈ 6 500 archivos |
| Desempaquetado estático de capas internas (UPX, etc.) | ⏳ | No implementado: ClamAV desempaqueta UPX internamente; un desempaquetador propio queda para más adelante |
| Scripts: desofuscador (Base64, códigos de carácter, -f, batch, invertidos), 16 reglas nuevas, Python | ✅ | `DeobfuscationTests`; 0 FP en 3 216 scripts |
| Documentos: VBA (MS-OVBA), XLM, plantilla remota, Follina, DDE, RTF Equation, PDF (FlateDecode), LNK, OneNote, HTML smuggling | ✅ | `DocumentTests`; 0 FP en documentos reales |
| Reglas YARA propias de técnicas y familias (6) validadas contra el banco | ✅ | `TechniqueRuleTests`; 0 coincidencias en 6 467 archivos legítimos |
| Evidencias: gravedad, acción recomendada, familias independientes, fecha; estadísticas por fuente (`santalla stats`) | ✅ | `ScoringTests` |
| Firmas ClamAV no oficiales solas = Sospechoso | ✅ | Falsos positivos reales de Porcupine y R-fx |
| Motores en paralelo y perfiles de rendimiento | ✅ | 1 500 archivos de System32: 72 / 48 / 45 s |
| Tasa de detección con malware real | ⏳ | Requiere VM aislada (Fase de laboratorio); nunca en este equipo |

## Fase A — detalle

| Tarea | Estado | Evidencia |
|---|---|---|
| Pruebas aisladas del servicio real (antes fallaban 3/72) | ✅ | `.lab\test-runs` + regla exclusiva de la suite |
| S1 escalada a SYSTEM: binarios externos solo desde rutas protegidas | ✅ | `PathSecurityTests` |
| S2 ACL de `%ProgramData%\SantallaAV` (Usuarios RX, propietario Administradores) | ✅ | Escritura denegada en la instalación real |
| S3/S4 GUI y CLI en modo cliente; IPC con identidad, suplantación y elevación | ✅ | `ServiceChannelTests`; GUI y CLI reales |
| Perfil `Commercial`/`PersonalResearch` y catálogo de licencias | ✅ | `LicensingTests` |
| Instalador: manifiesto, preparación + intercambio, rollback, reparación, recuperación, registro | 🧪 | Actualización y `-Repair` probados en real (archivo alterado detectado y repuesto); desinstalación sin ejecutar en real |
| Servicio: privilegios mínimos, supervisión de clamd, integridad al arrancar | ✅ | `sc qprivs`; registro "programa y bases verificados" |
| Señuelos ajenos solo en carpetas protegidas; cierre de alertas revisadas | ✅ | `ProtectionTests` |
| S9 privacidad de la base operacional entre usuarios | ⏳ | Documentado en AUDIT_V2 |

Leyenda: ✅ implementado y probado · 🧪 implementado, prueba parcial · ⏳ pendiente · ❌ fuera de alcance de la fase

## Fase 0 — Diseño

| Tarea | Estado | Dónde |
|---|---|---|
| Arquitectura, módulos, árbol, interfaces | ✅ | `docs/ARCHITECTURE.md` |
| Dependencias y licencias | ✅ | `docs/LICENSES.md` |
| Limitaciones de VirusTotal / VTAI | ✅ | `docs/VIRUSTOTAL.md` |
| Plan de pruebas | ✅ | `docs/TEST_PLAN.md` |

## Fase 1 — MVP

| Módulo | Estado | Evidencia |
|---|---|---|
| Solución .NET 10 modular (11 proyectos) | ✅ | `dotnet build` sin avisos |
| SHA-256/SHA-1/MD5 en una pasada | ✅ | `EngineTests.Hasher_matches_known_vectors` |
| SQLite: 5 bases separadas (firmas, inteligencia, comportamiento, YARA, operacional) con todas las tablas pedidas | ✅ | `Santalla.Data/Schemas.cs`, pruebas de integración |
| Firmas de hash + lista negra/blanca | ✅ | `ScanIntegrationTests.Blacklist_whitelist_and_cache` |
| Motor YARA (yara64 4.6, por lotes, conjunto local + paquete compilado) | ✅ | `ScanIntegrationTests`, `UpdateTests.Third_party_rules_travel_compiled…` |
| Reglas YARA propias (8 reglas, sin autodetección) | ✅ | `rules/yara/santalla`, validadas con `--fail-on-warnings` |
| Motor ClamAV (clamd INSTREAM, proceso separado por GPL) | ✅ | EICAR por INSTREAM → `Eicar-Test-Signature FOUND`; 3 642 941 firmas cargadas |
| Heurística de scripts (33 reglas en behavior.db) | ✅ | `EngineTests`, laboratorio |
| Heurística PE (13 comprobaciones) | ✅ | `EngineTests.Pe_heuristics_…` |
| Authenticode (incrustada + catálogo de Windows) | ✅ | `EngineTests.Authenticode_…` |
| ZIP anidado con límites anti-bomba y anti-traversal | ✅ | `EngineTests.Zip_extraction_…` |
| Clasificación 4 estados + puntuación configurable y explicada | ✅ | `ScoringTests` (12 casos) |
| Caché de veredictos invalidada por versión de contenido y lógica | ✅ | `ScanIntegrationTests.Cached_verdict_is_invalidated…` |
| Cuarentena cifrada, ACL, verificación, restauración, borrado definitivo explícito | ✅ | `QuarantineTests` |
| Conector VirusTotal v3 (hash, caché por riesgo, cuotas, cola, reintentos, DPAPI) | 🧪 | Parser/caché/cuotas probados; **sin prueba contra la API real (no hay clave)** |
| Envío a VirusTotal con política y confirmación | 🧪 | `SubmissionGuard` probado; subida real sin probar |
| CLI `santalla` | ✅ | usada en todas las pruebas de laboratorio |
| GUI WPF: 12 secciones + panel de inteligencia, notificaciones (banner + bandeja) | 🧪 | Arranca, carga motores, panel principal verificado por captura; resto de pantallas sin prueba automatizada |

## Módulo crítico — Threat Intelligence Acquisition & Signature Management

| Tarea | Estado | Evidencia |
|---|---|---|
| Fuentes: ClamAV (freshclam), YARAify, Feodo | ✅ | Descarga real: 1 977 reglas aceptadas / 129 rechazadas por licencia; 5 IOC |
| Fuentes: MalwareBazaar, ThreatFox, URLhaus | 🧪 | Parsers probados con datos de ejemplo; requieren Auth-Key y uso no comercial (o suscripción) |
| Normalización, validación de entradas, deduplicación, fusión de confianza | ✅ | `IntelTests` |
| Caducidad de IOC de red; los hashes no caducan | ✅ | Feodo: IOC offline caducados |
| Historial de cambios, errores por fuente | ✅ | `ChangeLog`, `IntelErrors` |
| Validación YARA: sintaxis, rendimiento, corpus benigno, laboratorio | ✅ | Real: 1 881 validadas, 79 rechazadas por FP |
| Aprobación humana obligatoria (ninguna IA activa reglas) | ✅ | `YaraPipelineTests` |
| Promoción de hashes con descarte por corpus benigno | ✅ | `YaraPipelineTests.Hash_promotion_…` |
| Paquetes firmados ECDSA P-256, completos y delta, publicación en canal | ✅ | `UpdateTests`, laboratorio |
| Cliente de actualización: verificación, versión monótona, backup, rollback automático y manual | ✅ | `UpdateTests` |
| Funcionamiento sin Internet con lo último descargado | ✅ | Toda la suite se ejecuta sin red |
| Panel de inteligencia (firmas, fecha, fuentes, amenazas, IOC, YARA, últimas, errores, equipos) | 🧪 | GUI + `santalla intel status` |
| Estado de sincronización de equipos | 🧪 | Por carpeta compartida (`status/*.json`); sin servidor central |
| No distribuir muestras; no usar VT como firmas | ✅ | por diseño (`PackageBuilder` solo exporta firmas/reglas/IOC aprobados) |

## Corrección de alcance (2026-12-07): modelo por equipo y base de firmas máxima

| Tarea | Estado | Evidencia |
|---|---|---|
| VirusTotal y abuse.ch con la clave gratuita de cada equipo (sin plan de pago, sin servidor propio) | ✅ | se activan solos al configurar la clave; `FeedTests`, docs/VIRUSTOTAL.md |
| ClamAV no oficiales (SaneSecurity + R-fx), validadas con clamscan antes de instalar | ✅ | 18 bases, 58 928 firmas (13 bases inútiles retiradas en la auditoría del 2026-12-08) |
| VirusShare 43,3 M MD5 en conjunto binario ordenado (661 MB, búsqueda sin cargar en RAM) | ✅ | descarga real 21 min; `FeedTests` |
| LOLDrivers (drivers maliciosos y vulnerables) | ✅ | 2 333 drivers |
| YARA-Forge (Manager) con filtro de licencias por regla | 🧪 | probado con reglas de ejemplo; descarga real pendiente |
| **Total firmas locales en el laboratorio** | ✅ | **47 026 377** |

## Fase 2 — Protección

| Tarea | Estado | Evidencia |
|---|---|---|
| Monitor de archivos en tiempo real (usuario, todas las unidades fijas) con cuarentena automática | ✅ | `ProtectionTests.Real_time_monitor…` |
| Supervisión de procesos (WMI), padre-hijo, línea de comandos; termina solo si la imagen es MALICIOSA | 🧪 | heurística probada; terminación sin prueba con malware real |
| Persistencia (Run, Winlogon, inicio, tareas, servicios) | ✅ | `ProtectionTests` |
| Manipulación de seguridad (Defender, UAC, cortafuegos, bases propias) — solo alerta | 🧪 | sin prueba automatizada (requiere cambiar el registro real) |
| Ransomware: señuelos + tasa de cambios + Restart Manager | ✅ | `ProtectionTests` |
| Conexiones a C2 conocidos (Feodo/ThreatFox) con PID | 🧪 | tabla TCP probada; sin C2 real |
| Servicio Windows `SantallaAV` + IPC con GUI/CLI | ✅ | Instalado en este equipo (2026-12-08): LocalSystem, inicio automático, clamd, 9 señuelos, C:\ y D:\ vigilados; reinicio del equipo no probado |
| Actualizaciones automáticas (planificador de fuentes) | ✅ | `FeedTests`, ejecución real |
| GUI: página de tiempo real, eventos, notificaciones, totales de firmas | 🧪 | compila; sin prueba de interfaz automatizada |

## Fase 3 — Inteligencia

| Tarea | Estado | Evidencia |
|---|---|---|
| Autoenriquecimiento (cola VT/MB → hash verificado → firma local + reanálisis) | 🧪 | regla de verificación probada; sin clave VT real |
| Generación asistida de reglas YARA (Proposed, texto escapado) | ✅ | `YaraPipelineTests.Rule_generator…` |
| Gestión de IOC (`intel ioc search/fp`) | 🧪 | CLI compilada; sin prueba automatizada |
| Correlación (`santalla correlate`) | 🧪 | CLI compilada |
| Integración de múltiples fuentes | ✅ | 8 fuentes por equipo + 3 del Manager |

## Fase 4 — Producto

| Tarea | Estado | Evidencia |
|---|---|---|
| Distribución autocontenida (`scripts/publish.ps1`) | ✅ | 318 MB; `santalla status` funciona sin SDK |
| Instalador/desinstalador del servicio (`scripts/install.ps1`, `uninstall.ps1`) | 🧪 | v0.2.0: actualización con verificación y rollback probada en real; `-Repair` y desinstalador no ejecutados en real |
| Políticas firmadas en paquetes (administración centralizada opcional) | ✅ | `UpdateTests.Signed_policy…` |
| Minifiltro firmado | ❌ | evaluado en docs/MINIFILTER.md: requiere certificado EV (de pago) |
| Firma de código de los ejecutables | ❌ | requiere certificado (de pago). Alternativa implementada: manifest.json + SHA256SUMS publicados + paquetes ECDSA (ver COMMERCIALIZATION.md §4) |

## Problemas conocidos

1. **Microsoft Defender bloquea textos de reglas YARA comunitarias**. Mitigado (reglas compiladas en los
   clientes; en el Manager los bloqueos dejan la regla *Proposed*). 5 reglas quedaron *Rejected* en la base de
   laboratorio antes de la corrección.
2. EICAR escrito en disco lo elimina Defender; ClamAV se verificó con EICAR en memoria.
3. **ClamAV es lento con PE grandes**: 128–254 s para 150 drivers (96 MB) con solo firmas oficiales (clamscan;
   varía con la caché de disco). A/B limpio del 2026-12-08 (carpetas de bases separadas, orden alterno):
   oficiales 3 628 215 firmas → 142 s / 128 s; oficiales + 31 no oficiales 3 686 963 firmas → 143 s / 135 s;
   0 detecciones en ambos. Las bases no oficiales no son la causa, salvo MiscreantPunch (×12, retirada del perfil por defecto).
   Mitigación: se omiten en ClamAV los archivos de `%WINDIR%` firmados por catálogo (opción
   `clamAv.skipWindowsCatalogSigned`). Corrección: el dato antiguo de "1,7 s" era erróneo (clamd detenido).
4. Varios `clamd` simultáneos si se arrancaba otro mientras el primero cargaba firmas: corregido.
5. VirusShare incluye archivos benignos (5 `.Wdf` de Windows detectados): mitigado en la puntuación.
6. `clamd` consume ~960 MB de RAM y tarda ~22 s en arrancar; VirusShare ocupa 661 MB y ~2 GB de descarga inicial.
7. Monitor en espacio de usuario: actúa tras el evento; el sondeo WMI sin privilegios puede perder procesos muy breves.
8. ~~ProgramData escribible por usuarios~~: **resuelto en v0.2.0** (Fase A). Usuarios solo leen; el servicio es el
   único escritor y las órdenes que debilitan la protección exigen un administrador elevado.
9. Scripts/ejecutables sin firma ni reputación quedan *Desconocido* por política.
10. ZIP cifrados no se inspeccionan; RAR/7z solo vía ClamAV. Rutas no ASCII en YARA sin probar.

## Registro de cambios

* 2026-12-10 (v0.3.1, laboratorio de VM) — Primeras pruebas en máquinas limpias (Windows 10 1607 sin actualizar y
  Windows 11) por SSH desde el equipo de desarrollo. Corregidos 10 fallos (L1–L10 en docs/AUDIT_V2.md): el servicio ya
  no se detiene si falta WMI; YARA incluye su runtime de Visual C++; un fallo de YARA ya no rechaza las reglas; clamd
  solo carga las bases permitidas por el perfil de uso; instalador siempre en 64 bits y con .NET Framework 4.8 opcional;
  detección de arrays de códigos de carácter y de descarga+ejecución con certutil.

* 2026-12-08 (v0.3.0, Fase B) — Motor de detección multicapa: PE avanzado, identificación de empaquetadores,
  desofuscación de scripts, analizador de documentos, 6 reglas YARA propias, correlación de evidencias (síntomas de
  empaquetado y capacidades = una evidencia), gravedad y acción recomendada, estadísticas por fuente, motores en
  paralelo y perfiles de rendimiento. Banco de falsos positivos: 0 maliciosos en ≈ 6 500 archivos legítimos.

* 2026-12-08 (v0.2.0, Fase A del proyecto V2) — Auditoría integral (docs/AUDIT_V2.md); corregida una escalada local
  a SYSTEM (settings.json escribible + binDirectory); ACL de ProgramData; modo cliente de solo lectura e IPC
  autenticada; perfil de uso comercial con catálogo de licencias verificado; instalador con manifiesto, rollback y
  reparación; supervisión e integridad en el servicio. 87 pruebas en verde; actualización real verificada.

* 2026-12-07 (tarde) — Modelo por equipo para VT/abuse.ch; fuentes SaneSecurity, R-fx, VirusShare,
  LOLDrivers, YARA-Forge; Fases 2, 3 y 4 (servicio, monitores, enriquecimiento, generador de reglas,
  correlación, políticas firmadas, publicación/instalación). 65 pruebas en verde.
6. 2026-12-08: A/B limpio de ClamAV; repositorio privado en GitHub; servicio instalado en este equipo y
   corregidos 3 fallos que solo aparecían como servicio (señuelos, tubería, señuelos ajenos). 68 pruebas en verde.
7. 2026-12-08: GUI congelada al cambiar de pestaña (68 s, reproducido) → corregido (8-17 ms); falso positivo real
   de ClamAV en WPS Office firmado → regla de corroboración para binarios firmados; auditoría de duplicados
   (docs/BASE_DE_DETECCION.md): 13 bases inútiles retiradas, filtro de reglas YARA con lógica idéntica. 72 pruebas en verde.
   Nota: con el servicio instalado, la suite puede fallar de forma intermitente porque el tiempo real pone en
   cuarentena las muestras simuladas que crean las pruebas en %TEMP%\santalla-tests.
* 2026-12-07 — Arquitectura y documentación. Herramientas: .NET 10.0.404, YARA 4.6.0, ClamAV 1.5.5 +
  firmas oficiales. Implementación completa de Fase 1 y del módulo de inteligencia; 50 pruebas
  automatizadas en verde; laboratorio manual, pipeline real de inteligencia y medición de falsos positivos.
