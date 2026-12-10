# Dependencias externas y licencias

Criterio: coste económico cero y compatibilidad con un futuro producto comercial cerrado.
**Esto no es asesoramiento legal**: antes de comercializar, revisar cada término vigente.

## Componentes de software

| Componente | Uso | Licencia | Compatible con producto cerrado | Notas |
|---|---|---|---|---|
| .NET 10 SDK / runtime | plataforma | MIT | Sí | LTS hasta nov-2028 (.NET 8 terminó soporte el 10-nov-2026) |
| Microsoft.Data.Sqlite 10.0.15 | acceso a SQLite | MIT | Sí | incluye SQLitePCLRaw (Apache-2.0) y SQLite (dominio público); `lib.e_sqlite3` fijado a 2.1.14 por GHSA-2m69-gcr7-jv3q |
| System.Security.Cryptography.ProtectedData | DPAPI | MIT | Sí | |
| xUnit / Microsoft.NET.Test.Sdk | pruebas | Apache-2.0 / MIT | Sí | solo desarrollo |
| YARA 4.6 (`yara64.exe`, `yarac64.exe`) | motor de patrones | BSD-3-Clause | Sí | redistribuible incluyendo el aviso de copyright |
| Runtime de Visual C++ (`vcruntime140.dll`, `vcruntime140_1.dll`) junto a YARA | dependencia de `yara64.exe` | Licencia de Microsoft Visual Studio (archivos redistribuibles) | Sí | Distribución local junto a la aplicación, sin modificar; se toma del paquete oficial de ClamAV. Sin ella YARA no arranca en Windows sin el redistribuible instalado (0xC0000135) |
| .NET Framework 4.8 (instalador sin conexión `ndp48-x86-x64-allos-enu.exe`), opcional en `prereqs\` | requisito del monitor de procesos (WMI) en Windows 10 1607 | Licencia del redistribuible de Microsoft .NET Framework | Sí | Solo se instala si el equipo tiene una versión anterior; el instalador comprueba la firma de Microsoft antes de ejecutarlo |
| ClamAV 1.5 (`clamd`, `freshclam`) | motor de firmas | **GPL-2.0** | Sí, **como proceso separado** | No enlazar `libclamav` en proceso. Al redistribuir binarios ClamAV hay que ofrecer su código fuente (enlace al repositorio de Cisco-Talos basta con la oferta escrita). |

## Fuentes de inteligencia

| Fuente | Datos | Coste | Condiciones relevantes |
|---|---|---|---|
| ClamAV official DB (main/daily/bytecode) | firmas CVD/CLD | gratis | Descargar con freshclam desde el CDN oficial, **máx. 1 comprobación/hora** por IP (bloqueo si se excede). Santalla no redistribuye las bases: cada cliente las descarga. Para uso comercial a gran escala, Cisco recomienda montar un *private mirror* (cvdupdate). |
| MalwareBazaar (abuse.ch) | hashes + familia | gratis con Auth-Key | **Modelo por equipo**: cada instalación usa su propia Auth-Key gratuita y descarga directamente (no hay redistribución del editor). Se activa al configurar la clave. Términos (4-nov-2025) §3.1/§4.1: el uso comercial "puede requerir" suscripción Spamhaus; la responsabilidad de cada clave es de su titular. |
| ThreatFox | IOC (hash/URL/IP/dominio) | gratis con Auth-Key | Igual que MalwareBazaar. |
| URLhaus | URL maliciosas | gratis con Auth-Key | Igual que MalwareBazaar. |
| Feodo Tracker | IP de C2 botnet | gratis | §3.4: CC0, uso comercial y no comercial. Activado por defecto. |
| YARAify | reglas YARA comunitarias | gratis | §3.4: plataforma CC0, pero **cada regla declara su licencia** (`yarahub_license`). En la descarga real de 2 106 reglas: 54 CC BY-NC-SA, 35 CC BY-NC, 36 CC BY-SA, 2 CC BY-NC-ND → rechazadas por el filtro; solo se aceptan CC0, CC BY 4.0, MIT, BSD, Apache-2.0, DRL 1.1 y TLP:WHITE/CLEAR. CC BY 4.0 y DRL exigen atribución: el paquete conserva fuente y licencia de cada regla. |
| VirusTotal API v3 | reputación por hash | gratis con clave pública | **Modelo por equipo** (clave propia de cada instalación, cuota 4/min y 500/día). Ver `VIRUSTOTAL.md` para la nota sobre los términos de la API pública. |

## Fuentes de firmas descargadas por cada equipo (Fase 2)

| Fuente | Datos | Licencia / condiciones | Volumen medido |
|---|---|---|---|
| SaneSecurity (mirror rollernet) | firmas ClamAV no oficiales (malware, macros, JS, hashes, lista blanca) | uso libre; respetar frecuencia (cada 6 h) | 31 bases, 58 940 firmas |
| R-fx Linux Malware Detect | `rfxn.hdb`, `rfxn.ndb` | GPL-2.0 (datos de firmas) | incluido arriba |
| VirusShare | listas públicas de MD5 de muestras | descarga pública para investigación; incluye algún archivo benigno → ver puntuación | 512 listas, 43 319 290 MD5, 661 MB |
| LOLDrivers | drivers maliciosos y vulnerables (SHA-256) | Apache-2.0 | 340 maliciosos + 1 993 vulnerables |
| YARA-Forge (Manager) | ~10 000 reglas agregadas con licencia por regla | licencia de cada regla (filtro configurable) | según paquete core/extended/full |

## Reglas YARA de terceros (candidatas)

| Conjunto | Licencia | Comercial | Decisión |
|---|---|---|---|
| Reglas propias `rules/yara/santalla` | propietaria Santalla | Sí | activas |
| YARA-Forge (core) | agrega reglas con licencias variadas, metadato `license` por regla | Depende de la regla | Importar **filtrando por licencia** (MIT, BSD, Apache-2.0, CC0, DRL-1.1) |
| Neo23x0/signature-base | Detection Rule License 1.1 | Sí, con atribución | permitido con atribución |
| ReversingLabs reversinglabs-yara-rules | MIT | Sí | permitido |
| Elastic protections-artifacts | Elastic License 2.0 | Restringido | **excluido** hasta revisión legal |

## Prohibido

* Descargar o redistribuir bases propietarias de otros antivirus.
* Usar los resultados de VirusTotal como firmas: un informe de VT no se convierte en
  firma local salvo que el indicador sea confirmado por otra fuente autorizada o por el
  laboratorio propio (ver pipeline de validación).
