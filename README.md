# Santalla AV

Antivirus modular para **Windows 11 y Windows 10 x64** (C#/.NET 10, SQLite, YARA, ClamAV), construido sin costes de licencias.
* Motor propio de puntuación y correlación, con heurística PE y de scripts.
* Fuentes de firmas gratuitas, con control de licencia por fuente.
* Protección en tiempo real como servicio de Windows.
* Modelo de seguridad en el que **solo el servicio modifica los datos protegidos**.

> **Estado (2026-12-10, v0.3.1):** fases 1–3 implementadas; proyecto de evolución V2 en curso.
> * **Probado en máquinas virtuales limpias** (Windows 10 1607 sin actualizar y Windows 11): instalación, actualización y desinstalación reales. Se corrigieron 10 fallos que solo aparecían fuera del equipo de desarrollo ([hallazgos](docs/AUDIT_V2.md#hallazgos-del-laboratorio-de-vm-v031-2026-12-10)).
> * **Fase B completada:** motor de detección multicapa. Banco de falsos positivos: **0 maliciosos y 2 sospechosos en 6 467 archivos legítimos** ([resultados](docs/TEST_RESULTS.md)).
> * **Fase A completada:** auditoría integral, corrección de una escalada local a SYSTEM, permisos de ProgramData, IPC autenticada, perfil de licencias comercial, instalador con verificación y rollback.
> * **113/113 pruebas automatizadas en verde.**
> * Detalle: [PROJECT_STATUS.md](PROJECT_STATUS.md) · [auditoría](docs/AUDIT_V2.md) · [resultados](docs/TEST_RESULTS.md).

Santalla AV es una **capa complementaria**: convive con Microsoft Defender (nunca lo desactiva) y no pretende
sustituirlo. Ver la comparativa honesta en [docs/BASE_DE_DETECCION.md](docs/BASE_DE_DETECCION.md).

## Estado por fases

| Fase | Contenido | Estado |
|---|---|---|
| 1 — MVP | Análisis bajo demanda, motores locales, 4 veredictos, cuarentena cifrada, VirusTotal, CLI y GUI | ✅ implementada |
| Inteligencia | Threat Intelligence Manager: adquisición, validación de reglas, aprobación humana, paquetes firmados con rollback | ✅ implementada |
| 2 — Protección | Servicio `SantallaAV`: tiempo real en todas las unidades, procesos, persistencia, manipulación, ransomware, red, actualización automática | ✅ implementada e instalada |
| 3 — Inteligencia avanzada | Autoenriquecimiento, generador asistido de reglas YARA, gestión de IOC, correlación | ✅ implementada (parte sin prueba real: falta clave VT) |
| 4 — Producto | Distribución autocontenida, instalador, políticas firmadas | 🧪 parcial — minifiltro de kernel y firma de código requieren certificados de pago |
| V2-A — Auditoría y seguridad | ACL, servicio como único escritor, IPC autenticada, binarios confiables, instalador con manifiesto/rollback/reparación, licencias de fuentes | ✅ |
| V2-B — Motor de detección | PE avanzado, empaquetadores, desofuscación de scripts, documentos, YARA propias, correlación, perfiles de rendimiento | ✅ |
| V2-C…F | ETW/AMSI/memoria, ML local, protección de herramientas de IA, producto final | ⏳ |

## Qué contiene la base de detección

El número de firmas **no** es un indicador de calidad. Los 43,3 M de VirusShare son MD5 exactos, no patrones genéricos. Cada fuente tiene un estado de licencia (ver [docs/COMMERCIAL_FEEDS.md](docs/COMMERCIAL_FEEDS.md)):
* El perfil **Commercial** (por defecto en instalaciones nuevas) solo activa automáticamente LOLDrivers, Feodo y las reglas YARAify con licencia compatible.
* ClamAV oficial y SaneSecurity se activan solo si el usuario lo decide.
* VirusTotal pública, MalwareBazaar, ThreatFox, URLhaus y VirusShare solo están disponibles en el perfil **PersonalResearch** (uso personal no comercial).

| Fuente | Firmas | Qué detecta | Se actualiza |
|---|---:|---|---|
| ClamAV oficial (Cisco Talos) | 3 642 941 | Malware conocido: hashes de secciones PE, firmas lógicas, patrones, hashes de archivo | Cada 1 h |
| SaneSecurity (17 bases) | ≈ 11 000 | Macros Office, URL y adjuntos maliciosos, scripts dentro de comprimidos | Cada 6 h |
| R-fx Linux Malware Detect | 47 759 | Web shells PHP, malware de servidores Linux | Cada 6 h |
| VirusShare | 43 319 290 | MD5 de muestras catalogadas (coincidencia exacta) | Cada 24 h |
| LOLDrivers | 2 229 | Drivers maliciosos y vulnerables (BYOVD) | Cada 24 h |
| YARA (YARAify validadas + propias) | 1 889 | Familias de malware | Paquete firmado cada 4 h |
| Heurística + Authenticode | 46 reglas | Scripts y ejecutables sospechosos, firmas digitales alteradas | Con el programa |
| abuse.ch MalwareBazaar · ThreatFox · URLhaus | — | Hashes, IOC y URL de los últimos días | Cada 1 h, **con Auth-Key gratuita** |
| VirusTotal (en línea) | — | Reputación con ~70 motores | Bajo demanda, **con clave gratuita** (500/día) |

**Auditoría de duplicados (2026-12-08):** se retiraron 13 bases que no detectaban nada (solo firmas de prueba,
avisos de base discontinuada o publicidad). La redundancia restante es mínima: 312 firmas de contenido repetidas
de 3,1 M (0,01 %) y 12 reglas YARA con lógica idéntica, que el Manager ya descarta. Inventario completo, origen,
efectividad y comparativa con otros antivirus: **[docs/BASE_DE_DETECCION.md](docs/BASE_DE_DETECCION.md)**.

## Motor propio (v0.3)

| Capa | Qué analiza |
|---|---|
| Estructura PE | Secciones, punto de entrada, TLS, exportaciones (ReflectiveLoader), importaciones (inyección, hollowing, LSASS), overlay, checksum, drivers sin firma. Identifica compresores, protectores e instaladores |
| Scripts | PowerShell, JS/JScript, VBS, batch, HTA, Python y LNK. Desofuscación estática por capas: Base64, `-EncodedCommand`, `[char]`, `Chr()`, `fromCharCode`, `-f`, variables de batch, texto invertido |
| Documentos | Macros VBA (descompresión MS-OVBA propia) y XLM, plantillas remotas, Follina, DDE, RTF/Equation Editor, PDF (JavaScript, /Launch, FlateDecode), OneNote, HTML smuggling |
| YARA propias | Cobalt Strike, shellcode block_api, ransomware que impide la recuperación, ladrones de credenciales y monederos, webshells, shells inversas |
| Correlación | Las evidencias de una misma familia no se suman como si fueran independientes. Cada veredicto incluye gravedad, acción recomendada y familias de evidencia |

Perfiles de rendimiento: bajo consumo, equilibrado (por defecto) e intensivo (`limits.profile`). `santalla stats` muestra las detecciones y los falsos positivos por fuente.

## Cómo decide

* **4 veredictos:** Seguro, Sospechoso, Malicioso, Desconocido, con puntuación 0–100 y explicación de cada motivo.
* VirusTotal con 0 detecciones **no** convierte un archivo en Seguro; un solo motor tampoco lo hace Malicioso.
* Un ejecutable sin indicios ni evidencia de legitimidad (firma, reputación o lista blanca) queda **Desconocido**.
* **Corroboración:** un archivo con firma digital válida detectado por una sola fuente queda **Sospechoso** (alerta, sin
  terminar procesos ni cuarentena) hasta que otra fuente lo confirme. Evita falsos positivos como el de ClamAV sobre
  WPS Office encontrado en uso real.
* La heurística sola nunca llega a Malicioso.

## Modelo de seguridad (v0.2.0)

* `%ProgramData%\SantallaAV` y el programa solo pueden modificarlos SYSTEM y Administradores. La cuarentena y las credenciales solo las ven ellos.
* La GUI y la CLI abren las bases en **solo lectura** y piden los cambios al servicio por una tubería local.
  * El servicio identifica al usuario por su token.
  * Solo analiza los archivos que ese usuario puede leer.
  * Exige un **administrador elevado** para exclusiones, lista blanca, configuración, restaurar o eliminar de la cuarentena, claves y paquetes.
* El servicio solo ejecuta binarios externos (YARA, ClamAV) desde carpetas que un usuario no puede alterar.
* Integridad: `manifest.json` con el SHA-256 de cada archivo, verificado al instalar, al reparar y al arrancar (`santalla verify`).
* **Sin firma Authenticode** (requiere un certificado de pago): Windows puede avisar de "editor desconocido". Ver [docs/COMMERCIALIZATION.md](docs/COMMERCIALIZATION.md).

## Protección en tiempo real (servicio de Windows)

* Archivos nuevos o modificados en todas las unidades fijas → análisis y **cuarentena automática** si es Malicioso.
* Procesos (traza WMI): cadenas sospechosas (Office → PowerShell codificado…); solo se termina un proceso si su
  ejecutable es Malicioso, nunca por heurística.
* Persistencia (Run, Winlogon, inicio, tareas, servicios), manipulación de seguridad (solo alerta), conexiones a C2
  conocidos.
* Ransomware: archivos señuelo ocultos en Documentos, Escritorio e Imágenes de cada usuario + tasa anómala de cambios.
* Es un monitor de **modo usuario**: no equivale a la interceptación en kernel de un antivirus comercial
  (ver [docs/MINIFILTER.md](docs/MINIFILTER.md)).

## Instalar (equipo de destino)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\publish.ps1   # dist\SantallaAV (autocontenido, 318 MB) + manifest.json + SHA256SUMS
# Como administrador:
powershell -ExecutionPolicy Bypass -File dist\SantallaAV\install.ps1 [-Profile Commercial|PersonalResearch]
powershell -ExecutionPolicy Bypass -File dist\SantallaAV\install.ps1 -Repair     # repone archivos dañados
powershell -ExecutionPolicy Bypass -File dist\SantallaAV\uninstall.ps1 [-RemoveSignatures | -RemoveData]
```

Instala en `C:\Program Files\SantallaAV`, datos en `C:\ProgramData\SantallaAV`, servicio `SantallaAV` (LocalSystem,
inicio automático, reinicio ante fallos), acceso directo a la GUI y `santalla` en el PATH. La primera descarga de
firmas se hace en segundo plano (VirusShare ≈ 2 GB). Desinstalar: `uninstall.ps1` (conserva los datos salvo `-RemoveData`).

Claves gratuitas opcionales, cifradas con DPAPI en cada equipo:

```powershell
santalla vt set-key        # VirusTotal
santalla abusech set-key   # MalwareBazaar, ThreatFox, URLhaus
```

## Uso (CLI)

```powershell
santalla status                  # motores, firmas, protección en tiempo real
santalla service status          # estado del servicio por la tubería local
santalla scan                    # análisis rápido (o una ruta; --quarantine para aislar)
santalla scan <ruta> --no-cache   # reanaliza todo, sin veredictos en caché
santalla quarantine list         # requiere administrador con el servicio instalado
santalla feeds status            # fuentes de firmas y última actualización
santalla update check            # paquete de inteligencia firmado
santalla verify                  # integridad del programa y de las bases
```

GUI: **Santalla AV** en el menú Inicio (12 secciones: panel principal, análisis, tiempo real, cuarentena,
historial, inteligencia, exclusiones, actualizaciones, configuración, registros…).

## Requisitos

* Windows 10 (desde 1607) o Windows 11, **64 bits**. Probado en VM con Windows 10 1607 sin actualizar y Windows 11 ([resultados](docs/TEST_RESULTS.md)).
* **.NET Framework 4.8** para el monitor de procesos (WMI). Windows 10 1903 y posteriores ya lo traen. En versiones anteriores, el instalador lo instala si el paquete incluye `prereqs\ndp48*.exe`. Sin él, el resto de la protección funciona y el servicio avisa.
* No hace falta instalar .NET 10 ni el runtime de Visual C++: el paquete es autocontenido.

## Desarrollo

| Herramienta | Versión | Dónde |
|---|---|---|
| .NET SDK | 10.0 | `%LOCALAPPDATA%\Microsoft\dotnet` |
| YARA | 4.6.0 win64 | `tools\yara\` (GitHub VirusTotal/yara) |
| ClamAV | 1.5.5 win x64 | `tools\clamav\` (GitHub Cisco-Talos/clamav) |

```powershell
$env:PATH = "$env:LOCALAPPDATA\Microsoft\dotnet;$env:PATH"
dotnet build Santalla.sln
dotnet test tests\Santalla.Tests
```

`tools\`, bases de firmas, claves privadas y `.lab\` no se versionan. `SANTALLA_HOME` o `--home <dir>` usan otro
directorio de datos (laboratorio, Manager). Con el servicio instalado, el tiempo real puede poner en cuarentena las
muestras simuladas de la suite de pruebas (en `%TEMP%\santalla-tests`) y provocar fallos intermitentes.

Proyectos: `Core`, `Data`, `Engine`, `Intel`, `IntelManager`, `Updater`, `Feeds`, `Host`, `Protection`, `Quarantine`,
`Service`, `Cli`, `App` + `tests/Santalla.Tests`.

## Seguridad

* No desactiva ni modifica Microsoft Defender y no instala controladores.
* Nunca borra archivos automáticamente: la acción máxima es la cuarentena reversible (AES-256-GCM + DPAPI, ACL de
  SYSTEM y Administradores).
* Nunca envía archivos a servicios externos sin política explícita y confirmación por archivo.
* Ninguna regla de terceros ni generada se activa sin validación (sintaxis, rendimiento, falsos positivos) y
  aprobación humana; las actualizaciones llegan firmadas (ECDSA P-256) con reversión automática.
* Nunca se usa malware real en equipos de producción: el laboratorio usa muestras simuladas inofensivas.

## Documentación

[Estado del proyecto](PROJECT_STATUS.md) · [auditoría V2](docs/AUDIT_V2.md) · [fuentes comerciales](docs/COMMERCIAL_FEEDS.md) ·
[comercialización](docs/COMMERCIALIZATION.md) · [resultados de pruebas](docs/TEST_RESULTS.md) · [base de detección, auditoría y comparativa](docs/BASE_DE_DETECCION.md) ·
[arquitectura](docs/ARCHITECTURE.md) · [fuentes de inteligencia](docs/INTEL_SOURCES.md) ·
[VirusTotal](docs/VIRUSTOTAL.md) · [plan de pruebas](docs/TEST_PLAN.md) · [minifiltro](docs/MINIFILTER.md) ·
[licencias](docs/LICENSES.md)
