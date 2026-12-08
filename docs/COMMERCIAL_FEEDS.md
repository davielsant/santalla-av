# COMMERCIAL_FEEDS — Fuentes de detección admisibles para la versión comercial

Verificado el **2026-12-08** en las páginas oficiales de cada proveedor (citas breves y URL de cada una).
**No es asesoramiento legal.** Una licencia dudosa no se interpreta como autorización: queda en `PENDING_REVIEW`.

## Cómo lo aplica el producto

* El catálogo está en `src/Santalla.Core/Config/FeedLicensing.cs`. La regla de activación, `FeedLicensing.Allowed`, es única para todas las fuentes.
* Pruebas: `LicensingTests`.
* El perfil de uso se guarda en `settings.json` → `licensing.profile`:
  * **`Commercial`** (por defecto en instalaciones nuevas):
    * `APPROVED` y `APPROVED_WITH_ATTRIBUTION` se activan automáticamente.
    * `DIRECT_DOWNLOAD_ONLY` y `PENDING_REVIEW` solo se activan si el usuario de ese equipo lo hace expresamente (`licensing.userOptIn`). Cada equipo las descarga directamente del proveedor; Santalla nunca las redistribuye.
    * `PERSONAL_RESEARCH_ONLY` y `REJECTED` no se activan nunca.
    * En las reglas YARA se excluyen además las licencias GPL y Elastic License 2.0, y nunca se aceptan las NC/ND.
  * **`PersonalResearch`**: uso no comercial en el propio equipo del usuario. Permite todas las fuentes, cada una con la clave gratuita de ese usuario.
    * Las instalaciones anteriores a este cambio pasan a este perfil, para no perder fuentes en silencio.
    * Este equipo de desarrollo está en este perfil.

## Estado por fuente

| Fuente | Propietario | Tipo | Licencia / términos | Comercial | Redistribución | Atribución | Restricciones de API | Actualización | Riesgo de FP | **Estado** |
|---|---|---|---|---|---|---|---|---|---|---|
| LOLDrivers | MagicSword | SHA-256 de drivers maliciosos y vulnerables | Apache-2.0 | Sí | Sí, con aviso | Aviso Apache §4 | Ninguna (HTTPS/GitHub) | Diaria | Bajo si se usan solo hashes exactos (las reglas por nombre son solo pistas) | **APPROVED** |
| Feodo Tracker | abuse.ch / Spamhaus | IP de C2 | CC0 (§3.4) | Sí ("commercial and non-commercial purposes") | Sí | No | Autenticación de plataforma; §7.3 prohíbe entrenar IA sin consentimiento | 5 min – diaria | Medio (IP reasignadas); solo para red | **APPROVED** (no usar para entrenar ML) |
| YARAify | abuse.ch | Reglas YARA comunitarias | Plataforma CC0; cada regla con su `yarahub_license` | Según regla | Según regla | Según regla (CC BY / BY-SA) | Auth-Key; ZIP cada 5 min | 5 min | Medio-alto; se validan contra corpus benigno | **APPROVED_WITH_ATTRIBUTION** (solo reglas CC0 / CC BY / CC BY-SA / MIT / BSD / Apache / DRL) |
| ClamAV oficial (CVD) | Cisco Talos | Firmas | **No hay licencia declarada para el contenido** | Sin declarar | Sin declarar; solo réplicas privadas para clientes propios | Sin declarar | Solo freshclam o cvdupdate; HTTP 429 si se excede; versiones obsoletas bloqueadas | Varias al día | Bajo-medio | **PENDING_REVIEW** (activable por el usuario; descarga directa con freshclam en cada equipo) |
| ClamAV binarios (clamd, freshclam) | Cisco Talos | Software | GPL-2.0 con excepción OpenSSL; libclamunrar con licencia UnRAR | Sí | Sí, con obligaciones GPL | Licencias y avisos de terceros | — | — | — | **APPROVED_WITH_ATTRIBUTION** como proceso separado (ver COMMERCIALIZATION.md) |
| SaneSecurity (bases propias) | Sanesecurity | Firmas ClamAV no oficiales | Términos propios: uso comercial gratuito ("free of charge in commercial products"); sin copia ni reproducción | Sí | **No** | Se pide (no se exige) correo con empresa y producto | Las réplicas pueden bloquear IP por abuso | Varias al día | Bases calificadas Low/Med/High | **DIRECT_DOWNLOAD_ONLY** |
| SaneSecurity terceros (bofhland, Porcupine, OITC winnow, MiscreantPunch) | Varios | Firmas | Términos de cada autor no publicados | Sin declarar | Sin declarar | — | — | — | — | **PENDING_REVIEW** |
| R-fx LMD (`rfxn.hdb/.ndb`) | R-fx Networks | Hashes y patrones (Linux / web shells) | GPL-2.0 el software; **sin licencia declarada para las firmas** | Sin declarar | Sin declarar | — | Sin términos de CDN | 6 h | Poca relevancia en Windows | **PENDING_REVIEW** |
| VirusShare | VirusShare | Listas MD5 | Sin términos comerciales; acceso por invitación | No consta | No consta | — | Prohibidos bots/scraping | Irregular | **Alto** (incluye PUA, adware, instaladores, archivos de Windows) | **PERSONAL_RESEARCH_ONLY** |
| MalwareBazaar, ThreatFox, URLhaus | abuse.ch / Spamhaus | Hashes, IOC, URL | Gratis para "not-for-profit purposes"; el uso comercial puede exigir suscripción Spamhaus | **No sin suscripción** | No (§7.3) | — | Auth-Key, límites de consulta y exportación | Tiempo real | Medio | **REJECTED** en el perfil comercial |
| VirusTotal API pública | Google | Reputación con ~70 motores | Términos de VT: la API pública "must not be used in commercial products or services" | **No** | No | — | 4/min, 500/día | — | — | **REJECTED** en el perfil comercial (conector desacoplado para uso personal y una futura API premium autorizada) |

## Fuentes adicionales candidatas (no integradas aún)

| Fuente | Licencia | Estado propuesto | Nota |
|---|---|---|---|
| ReversingLabs YARA rules | MIT | APPROVED_WITH_ATTRIBUTION | Reglas de malware Windows con pocos FP |
| ESET malware-ioc | BSD-2-Clause | APPROVED_WITH_ATTRIBUTION | IOC y YARA |
| Florian Roth signature-base | DRL 1.1 (excepto reglas con otra licencia declarada) | APPROVED_WITH_ATTRIBUTION | Conservar autor y referencia; descartar reglas con `license` distinto. Las versiones ≤ 2.0 eran CC BY-NC: no usar |
| Malpedia signator-rules | CC BY-SA 4.0 | APPROVED_WITH_ATTRIBUTION | Reglas autogeneradas: validar FP |
| Google GCTI / BinaryAlert | Apache-2.0 | APPROVED_WITH_ATTRIBUTION | GCTI sin actualizar desde 2023 |
| YARA-Forge (paquete) | Mixta: el `license_url` de cada regla | PENDING_REVIEW como paquete | Filtrar regla a regla; excluye Elastic por diseño |
| Elastic protections-artifacts | Elastic License 2.0 | PENDING_REVIEW, no usar | Restringe su uso en productos |

## Consecuencia honesta para la detección

El perfil comercial pierde, mientras no se aclaren sus términos o el usuario no los active:
* Las bases oficiales de ClamAV (3,6 M de firmas).
* SaneSecurity.
* R-fx.
* VirusShare (43,3 M de MD5).
* MalwareBazaar, ThreatFox y URLhaus.
* VirusTotal.

Con lo aprobado, la detección del perfil comercial depende del **motor propio**: heurística PE y de scripts, reglas YARA propias, reglas YARA de terceros aprobadas, LOLDrivers, Feodo, Authenticode y correlación. Por eso las Fases B–E priorizan el motor propio frente al número de firmas.

## Acciones abiertas (sin costo)

1. Pedir por escrito a Cisco Talos la licencia del contenido de las CVD (GitHub o lista clamav-users).
2. Pedir a R-fx los términos de sus firmas.
3. Enviar a SaneSecurity el correo de cortesía (empresa y producto) cuando exista el producto comercial.
4. Integrar ReversingLabs, ESET y signature-base (DRL) con el filtro de licencia por regla y validación de FP.
