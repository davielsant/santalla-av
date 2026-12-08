# Santalla AV — Arquitectura

> Nombre del producto: **Santalla AV** (el documento de requisitos también menciona
> "TELEdata Sentinel AV"; se usa Santalla AV como nombre de código y de espacios de nombres).

## 1. Principios

1. **Local primero.** El veredicto se obtiene con firmas, YARA, ClamAV y heurística locales.
   VirusTotal y abuse.ch *enriquecen*, nunca son imprescindibles.
2. **Coste cero.** Solo se usan componentes y fuentes gratuitas (ver `LICENSES.md`).
3. **Núcleo cerrado, extensiones abiertas.** Todo motor y toda fuente de inteligencia
   implementa una interfaz de `Santalla.Core`; añadir una fuente nueva no modifica el núcleo.
4. **Nada se activa sin validar.** Reglas e indicadores nuevos pasan por un pipeline
   (sintaxis → corpus benigno → corpus de laboratorio → aprobación) antes de llegar a clientes.
5. **Nunca destruir.** En las fases iniciales no se borra ningún archivo automáticamente:
   la acción máxima es la cuarentena reversible.
6. **Honestidad técnica.** El monitor de fase 2 es de espacio de usuario; **no** equivale a
   la interceptación de un minifiltro de kernel (fase 4).

## 2. Vista de componentes

```
                    ┌──────────────────────────┐      ┌──────────────────────────┐
                    │  Santalla.App (WPF GUI)  │      │  Santalla.Cli (consola)  │
                    └────────────┬─────────────┘      └────────────┬─────────────┘
                                 │   (fase 1: in-process · fase 4: named pipe al servicio)
                    ┌────────────▼──────────────────────────────────▼─────────────┐
                    │                 Santalla.Engine  (ScanOrchestrator)           │
                    │  Hashing · HashSignatureEngine · YaraEngine · ClamAvEngine ·  │
                    │  PeHeuristics · ScriptHeuristics · RiskScorer · ArchiveWalker │
                    └───┬─────────────────┬───────────────────┬────────────────────┘
                        │                 │                   │
        ┌───────────────▼───┐  ┌──────────▼─────────┐  ┌──────▼──────────────┐
        │ Santalla.Intel    │  │ Santalla.Quarantine │  │ Santalla.Data       │
        │ VirusTotal v3     │  │ AES + DPAPI + ACL   │  │ SQLite (4 BD)       │
        │ MalwareBazaar ... │  └─────────────────────┘  └──────▲──────────────┘
        └───────────────────┘                                  │ aplica paquetes
                                                     ┌─────────┴───────────┐
   (servidor / laboratorio)                          │  Santalla.Updater   │
   ┌────────────────────────────────────────┐        │  verifica ECDSA,    │
   │ Santalla.IntelManager                  │──────► │  versiona, rollback │
   │ descarga · normaliza · deduplica ·     │ paquete└─────────────────────┘
   │ confianza · caduca · valida YARA ·     │ firmado
   │ genera paquete incremental · firma     │
   └────────────────────────────────────────┘
```

## 3. Módulos y responsabilidades

| Proyecto | Responsabilidad | Depende de |
|---|---|---|
| `Santalla.Core` | Modelos (Verdict, ScanResult, Finding, Indicator…), interfaces, configuración y política de puntuación. Sin E/S. | — |
| `Santalla.Data` | SQLite: esquema, migraciones, repositorios. Cuatro bases separadas (firmas, inteligencia, comportamiento, YARA) + base operacional (historial, incidentes, cuarentena). | Core |
| `Santalla.Engine` | Hashing (SHA-256/SHA-1/MD5 en una pasada), motores de detección, heurística PE y scripts, recorrido de ZIP, `RiskScorer`, `ScanOrchestrator`. | Core, Data |
| `Santalla.Intel` | Conectores externos: VirusTotal v3, MalwareBazaar, ThreatFox, URLhaus, Feodo Tracker, YARAify. Limitador de tasa, reintentos, caché, cola de pendientes, almacén de API keys con DPAPI. | Core |
| `Santalla.Quarantine` | Aislamiento cifrado, metadatos, restauración controlada, eliminación definitiva explícita. | Core, Data |
| `Santalla.IntelManager` | *Threat Intelligence Manager*: adquisición, normalización, deduplicación, confianza, obsolescencia, historial, validación de reglas, generación y firma de paquetes. Se ejecuta en el servidor/laboratorio del editor, **no** en el cliente. | Core, Data, Intel, Engine |
| `Santalla.Updater` | Cliente de actualización: verificación de firma ECDSA P-256, control de versión, aplicación transaccional, rollback. | Core, Data |
| `Santalla.Host` | Raíz de composición del cliente (`SantallaRuntime`): construye y conecta los módulos; carga la base heurística y las reglas YARA propias. La reutilizarán GUI, CLI y servicio. | todos salvo IntelManager |
| `Santalla.Feeds` | Fuentes que descarga cada equipo (FreshClam, SaneSecurity/R-fx, VirusShare, LOLDrivers, abuse.ch, paquete firmado, cola de VirusTotal) y su planificador. | Core, Data, Engine, Intel, IntelManager, Updater |
| `Santalla.Protection` | Fase 2/3: monitor de archivos, procesos (WMI), persistencia, manipulación, señuelos anti-ransomware, conexiones a C2, autoenriquecimiento, IPC por tubería. | Host |
| `Santalla.Service` | Servicio Windows `SantallaAV` (LocalSystem) que aloja la protección y las actualizaciones. | Protection |
| `Santalla.Cli` | Interfaz de línea de comandos (scan, quarantine, feeds, protect, service, intel, update, vt). Usada también por pruebas. | Host, IntelManager, Protection |
| `Santalla.App` | GUI WPF (12 secciones + panel de inteligencia). | todos |
| `Santalla.Service` | *(fase 2/4)* Servicio Windows que aloja el motor y el monitor en tiempo real. | todos |
| `Santalla.Tests` | xUnit: unitarias e integración (sin Internet). | todos |

## 4. Árbol de directorios

```
antivirus_santalla/
├─ PROJECT_STATUS.md            estado vivo del proyecto
├─ README.md
├─ Santalla.sln
├─ Directory.Build.props        opciones comunes (net8.0, nullable, warnings)
├─ docs/
│  ├─ ARCHITECTURE.md  LICENSES.md  VIRUSTOTAL.md  TEST_PLAN.md  INTEL_SOURCES.md
├─ src/
│  ├─ Santalla.Core/            Models/ Abstractions/ Config/
│  ├─ Santalla.Data/            Schema/ Repositories/
│  ├─ Santalla.Engine/          Hashing/ Signatures/ Yara/ ClamAv/ Heuristics/ Scoring/
│  ├─ Santalla.Intel/           VirusTotal/ AbuseCh/ Http/ Secrets/
│  ├─ Santalla.Quarantine/
│  ├─ Santalla.IntelManager/    Sources/ Pipeline/ Packaging/
│  ├─ Santalla.Updater/
│  ├─ Santalla.Cli/
│  └─ Santalla.App/             (WPF)
├─ rules/
│  ├─ yara/santalla/            reglas propias (versionadas)
│  └─ yara/external/            reglas de terceros descargadas (no versionadas)
├─ tests/
│  ├─ Santalla.Tests/
│  └─ lab/                      corpus de pruebas: benignos, EICAR generado, scripts, zip
└─ tools/                       binarios de terceros (yara, clamav) — fuera de git
```

Datos en tiempo de ejecución: `%ProgramData%\SantallaAV\` (o `%LOCALAPPDATA%\SantallaAV\`
si no se ejecuta como administrador):

```
SantallaAV/
├─ db/   signatures.db  intel.db  behavior.db  yara.db  santalla.db
├─ rules/active/        reglas YARA compiladas en uso
├─ updates/             paquetes recibidos + copias para rollback
├─ quarantine/          blobs cifrados *.sqf
├─ clamav/              bases CVD/CLD gestionadas por freshclam
└─ logs/
```

## 5. Interfaces entre componentes (contratos en `Santalla.Core.Abstractions`)

```csharp
interface IDetectionEngine            // firmas, YARA, ClamAV, heurística…
{
    string Name { get; }
    bool IsAvailable { get; }
    Task<IReadOnlyList<Finding>> AnalyzeAsync(ScanTarget target, CancellationToken ct);
}

interface IReputationProvider          // VirusTotal, MalwareBazaar, …
{
    string Name { get; }
    Task<ReputationReport?> LookupHashAsync(string sha256, CancellationToken ct);
}

interface IIntelSource                 // usado por IntelManager para adquisición masiva
{
    string Name { get; }
    Task<IntelBatch> FetchAsync(DateTimeOffset? since, CancellationToken ct);
}

interface IRiskScorer   { Assessment Score(ScanTarget t, IEnumerable<Finding> f, ReputationReport? r); }
interface IQuarantine   { QuarantineEntry Isolate(...); void Restore(...); void Delete(...); }
interface IUpdateClient { UpdateResult Apply(string packagePath); UpdateResult Rollback(); }
```

* Un `Finding` lleva: motor, regla/firma, categoría, peso, confianza, evidencia.
* El `RiskScorer` combina hallazgos ponderados (configurable en `scoring.json`)
  y produce `Verdict { Safe, Suspicious, Malicious, Unknown }` + puntuación 0–100 + explicación.
* Reglas de diseño del veredicto:
  * Ausencia de detecciones en VT **no** produce `Safe`: sin evidencia positiva de
    legitimidad (firma digital válida, lista blanca, VT con muchos motores y reputación
    positiva) el resultado es `Unknown`.
  * Un único motor de VT no basta para `Malicious` (umbral configurable, por defecto ≥ 5
    motores o firma local de alta confianza).

## 6. Flujo de análisis bajo demanda

1. Enumerar archivos (excluyendo rutas de exclusiones, cuarentena y la propia app).
2. Hash SHA-256/SHA-1/MD5 en una sola lectura (streaming, buffer 1 MiB).
3. Lista blanca → `Safe` inmediato si el hash está aprobado.
4. Caché local (`Files` + `VirusTotalReports` no caducados).
5. Motores locales en paralelo: hash, YARA, ClamAV (si `clamd` disponible), heurística.
6. Si el resultado no es concluyente y la política lo permite: consulta VT por hash
   (nunca subida automática).
7. Puntuación → veredicto → acción según política (registrar / preguntar / cuarentena).
8. Persistir en `ScanHistory`, `Detections`, `Incidents`.

## 7. Threat Intelligence Manager (adquisición centralizada)

Pipeline por fuente: `Fetch → Normalize → Validate → Deduplicate → Score confidence →
Expire → Diff contra versión anterior → Package → Sign`.

* **Normalización** a `Indicator { Type(sha256|md5|url|domain|ip|yara), Value, Family,
  Source, Confidence, FirstSeen, LastSeen, Classification, Evidence, ValidationState }`.
* **Deduplicación** por `(Type, Value)`; varias fuentes elevan la confianza.
* **Caducidad**: hashes no caducan (un hash malicioso lo es para siempre, salvo FP);
  URL/IP/dominio caducan a 30/14/60 días sin avistamientos (configurable).
* **Validación YARA**: compilación (`yarac`), ejecución contra el corpus benigno
  (0 coincidencias exigidas), contra el corpus de laboratorio, y estado `Proposed →
  Validated → Approved → Active`. Ninguna IA puede saltarse la aprobación.
* **Paquete**: ZIP con `manifest.json` (versión, base, tipo full/delta, SHA-256 por
  fichero) + `manifest.sig` (ECDSA P-256 / SHA-256). La clave privada vive solo en el
  equipo de firma; el cliente incorpora la clave pública.

### Separación de bases
| Base | Contenido | Va al cliente |
|---|---|---|
| A. Signature DB (`signatures.db`) | hashes maliciosos validados + familia | sí |
| B. Threat Intelligence DB (`intel.db`) | IOC, reputación, metadatos, informes VT | parcial (IOC aprobados) |
| C. Behavioral Rules DB (`behavior.db`) | reglas heurísticas/comportamiento | sí |
| D. YARA Rules DB (`yara.db` + `.yarc`) | reglas, versión, estado, estadísticas FP | sí (solo aprobadas) |
| E. Malware Research Repository | muestras | **nunca** — solo laboratorio aislado |

## 8. ClamAV: por qué `clamd` y no enlazar `libclamav`

`libclamav` es GPLv2. Enlazarla dentro del proceso de un producto propietario obliga a
licenciar el producto bajo GPL. La integración se hace contra **clamd** (proceso
independiente, protocolo TCP `INSTREAM`/`SCAN` en localhost) y **freshclam** para las
firmas oficiales: es la forma habitual y respeta la frontera de licencia ("mere
aggregation"). Si se aceptara GPL para un componente, se podría escribir un *wrapper*
GPL separado; no es necesario para el MVP.

Las bases CVD/CLD se descargan en cada cliente con freshclam desde el CDN oficial;
Santalla **no** las redistribuye ni las reempaqueta.

## 9. Seguridad

* No desactiva ni interfiere con Microsoft Defender; no instala controladores.
* API keys cifradas con DPAPI (ámbito usuario o máquina).
* Cuarentena: contenido cifrado AES-256-GCM (clave protegida con DPAPI), extensión
  no ejecutable, ACL restringida a SYSTEM/Administradores cuando hay privilegios.
* Paquetes de actualización con firma verificada antes de tocar ninguna base.
* Toda entrada externa (JSON de VT/abuse.ch, manifiestos) se valida: tamaños máximos,
  hashes en formato hexadecimal, rutas sin `..` dentro de ZIP.
* El cliente nunca ejecuta muestras. Análisis dinámico solo en VM de laboratorio.
* Registro de operaciones críticas (cuarentena, restauración, borrado, actualización).

## 9b. Protección en tiempo real (Fase 2)

```
 FileSystemWatcher (unidades fijas) ──► cola con espera de estabilidad ──► ScanOrchestrator (sesión RealTime)
 WMI ProcessStartTrace / sondeo ──► línea de comandos + padre-hijo + imagen ──► alerta / terminar si imagen MALICIOSA
 Instantáneas Run/Winlogon/Inicio/Tareas/Servicios ──► diferencias ──► analizar ejecutable
 Registro de directivas Defender/UAC/Firewall + bases propias ──► alerta de manipulación (nunca modifica)
 Señuelos ocultos + tasa de cambios ──► alerta crítica de ransomware (Restart Manager identifica el proceso)
 GetExtendedTcpTable ──► IOC IP:puerto (Feodo/ThreatFox) ──► alerta de C2 + analizar el proceso
 Cola VirusTotal/MalwareBazaar ──► EnrichmentService ──► hash verificado → firma local + reanálisis
                  │
           EventBus ──► incidentes (SQLite) · tubería SantallaAV.Protection ──► GUI / CLI
```

El servicio se ejecuta como LocalSystem con privilegios restringidos (`sc privs`). Las claves de API se guardan
con DPAPI de equipo en `secrets\`, cuya ACL solo permite el acceso a SYSTEM y a Administradores.

## 9c. Modelo de seguridad cliente/servicio (Fase A, v0.2.0)

```
 GUI / CLI (usuario, sin elevar)                         Servicio SantallaAV (LocalSystem, único escritor)
 ─────────────────────────────                          ───────────────────────────────────────────────
 SantallaRuntime(Client): SQLite Mode=ReadOnly  ◄──lee── %ProgramData%\SantallaAV (Usuarios: RX)
 ISantallaBackend = ServiceBackend ──tubería──►  ProtectionIpc: identidad = token del cliente (RunAsClient)
   · comprueba que la tubería la atiende           · órdenes administrativas → exige admin elevado + auditoría
     el PID del servicio (anti-suplantación)       · accesos a archivos suplantando al cliente (CanRead)
                                                   · análisis como trabajos (scan.start/poll/cancel)
                                                   · aislar = reanálisis y confirmación por el servicio
```

* **Modos** (`RuntimeMode`):
  * `Service`: el servicio.
  * `Client`: GUI y CLI cuando el servicio está instalado. Solo leen; no arrancan clamd ni compilan reglas.
  * `Standalone`: sin servicio o con `--home` (desarrollo, laboratorio, Manager).
* **Órdenes administrativas**:
  * Exclusiones, lista blanca y configuración.
  * Restaurar o eliminar elementos de la cuarentena.
  * Credenciales.
  * Paquetes y *rollback*.
  * Cierre de alertas.
* **Lo que puede pedir cualquier usuario**:
  * Estado y eventos (solo de rutas que puede ver).
  * Análisis (solo de archivos que puede leer).
  * Actualizar fuentes.
  * Aislar una amenaza confirmada.
* **Binarios externos**: un proceso privilegiado solo ejecuta `yara64`, `clamd` y similares si ni el archivo, ni su propietario, ni sus carpetas ascendentes pueden ser alterados por usuarios sin privilegios (`PathSecurity`). Así, `settings.json` no puede apuntar a un ejecutable ajeno.
* **Rutas**:
  * Las restauraciones rechazan *junctions*, enlaces, UNC y `..`.
  * La autoexclusión del análisis solo cubre carpetas protegidas por ACL.
* **Integridad**:
  * `manifest.json` (SHA-256 de cada archivo) se verifica al instalar, al reparar y al arrancar el servicio.
  * Al arrancar también se ejecuta `PRAGMA quick_check` de las bases.
* **Perfil de uso** (`licensing.profile`): `Commercial` o `PersonalResearch`. Decide qué fuentes de terceros pueden activarse (`FeedLicensing`, ver `COMMERCIAL_FEEDS.md`).

## 9d. Motor de detección multicapa (Fase B, v0.3.0)

```
 archivo ─► hash/lista blanca/caché ─► motores EN PARALELO sobre el lote ───────────────────────────────┐
             HashSignature · HashSet · YARA (propias + aprobadas) · ClamAV (si el perfil lo permite)     │
             Heuristic.PE (PeFile + PackerDetector) · Heuristic.Script (+ ScriptDeobfuscator)           │
             Heuristic.Document (OOXML/OLE/VBA, RTF, PDF, LNK, OneNote, HTML) · Authenticode           │
                                                                                                         ▼
 RiskScorer: familias de evidencia (hash, firma, regla YARA, heurística, reputación) ─► puntuación, veredicto,
             gravedad, acción recomendada · heurística con tope (60) · corroboración para firmados ·
             firmas .UNOFFICIAL solas = Sospechoso · reglas YARA "category=heuristic" en el bloque heurístico
```

* **Correlación dentro del motor PE**:
  * Los síntomas inherentes al empaquetado (W+X, secciones virtuales, entropía, pocas importaciones, TLS…) cuentan como una sola evidencia (`pe.packing_symptoms`, máx. 25) y se descartan si el empaquetador está identificado.
  * Las capacidades deducidas de importaciones cuentan como una sola evidencia (`pe.capabilities`, máx. 30).
* **Límites**:
  * Documentos: 64 MiB, 2 000 entradas ZIP, 20 MiB por entrada, 64 MiB descomprimidos por PDF.
  * Desofuscación: profundidad 3, 32 capas, 2 MiB por capa, 400 ms por expresión regular.
* **Perfiles** (`limits.profile`): `LowImpact`, `Balanced` y `Intensive`. Cambian el paralelismo, el tamaño de lote, el tamaño máximo de archivo y la profundidad de comprimidos, nunca las reglas activas.

## 10. Limitaciones conocidas del enfoque de fase 1–2

* Sin minifiltro no se puede bloquear un archivo *antes* de que se abra; el monitor de
  usuario reacciona tras el evento (con ventana de carrera).
* YARA se ejecuta mediante el binario oficial `yara64.exe` (subproceso). Es correcto y
  aislado, pero tiene coste de arranque; la fase 2 puede pasar a `libyara` vía P/Invoke
  compilando `libyara.dll` (BSD-3) o a un componente Rust (`yara-x`, BSD-3).
* ClamAV en Windows requiere `clamd` en ejecución para análisis rápidos; si no está,
  se usa `clamscan.exe` (lento: carga las firmas en cada ejecución) o se omite.
