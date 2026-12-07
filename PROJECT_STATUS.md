# PROJECT_STATUS — Santalla AV

Última actualización: 2026-12-07 · Versión 0.1.0 · Fase actual: **1 (MVP) + módulo crítico de inteligencia**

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

## Fase 2 — Protección (pendiente)

⏳ Monitor en espacio de usuario (FileSystemWatcher/ETW), supervisión de procesos y PowerShell,
persistencia (Run, tareas, servicios), comportamiento ransomware, servicio Windows, actualizaciones
automáticas programadas, `ProcessEvents` (tabla ya creada).

## Fase 3 — Inteligencia (pendiente)

⏳ Autoenriquecimiento, correlación, generación asistida de reglas (siempre con aprobación humana),
YARA-Forge con filtro de licencias, evaluación de VTAI como asistente del analista.

## Fase 4 — Producto (pendiente)

⏳ Minifiltro firmado (requiere certificado EV y firma de Microsoft: **tiene coste**), instalador,
firma de código de los ejecutables (**tiene coste**), clave de firma en HSM, administración central,
revisión legal de licencias (ClamAV GPL, abuse.ch comercial, VirusTotal privada).

## Problemas conocidos

1. **Microsoft Defender bloquea textos de reglas YARA comunitarias** (contienen fragmentos de malware).
   Mitigado: los clientes reciben reglas compiladas sin texto; en el Manager, los bloqueos dejan la regla
   *Proposed*. 5 reglas quedaron marcadas *Rejected* en la base de laboratorio antes de la corrección
   (no hay comando para re-encolarlas aún).
2. EICAR escrito en disco lo elimina Defender inmediatamente; ClamAV se verificó con EICAR en memoria.
3. El primer análisis de 1 053 archivos tardó 299 s; repetido sobre una base nueva tardó 21 s. Causa
   no aislada (hipótesis: caché fría del catálogo de firmas de Windows/Defender). Instrumentado el tiempo
   por motor en el registro para investigarlo.
4. Rutas con caracteres no ASCII: la salida de yara64 se lee como UTF-8; no probado con rutas no ASCII.
5. `clamd` consume ~960 MB de RAM con las bases completas y tarda ~22 s en arrancar.
6. Scripts y ejecutables sin firma ni reputación quedan *Desconocido* por política
   (`requireTrustEvidenceForExecutables`); con VirusTotal configurado muchos pasarán a Seguro.
7. ZIP cifrados no se inspeccionan (los marca como análisis incompleto); RAR/7z no soportados (ClamAV sí los inspecciona).
8. La GUI aplica algunos cambios de configuración solo tras reiniciarse.
9. Sin firma de código en los ejecutables (Fase 4).

## Registro de cambios

* 2026-12-07 — Arquitectura y documentación. Herramientas: .NET 10.0.404, YARA 4.6.0, ClamAV 1.5.5 +
  firmas oficiales. Implementación completa de Fase 1 y del módulo de inteligencia; 50 pruebas
  automatizadas en verde; laboratorio manual, pipeline real de inteligencia y medición de falsos positivos.
