# Integración con VirusTotal API v3 — diseño y limitaciones

Referencia: https://docs.virustotal.com/reference/overview

## Endpoints usados en fase 1

| Operación | Endpoint | Notas |
|---|---|---|
| Informe por hash | `GET /api/v3/files/{sha256}` | 404 = desconocido para VT (no implica limpio) |
| Subida (solo con autorización) | `POST /api/v3/files` (≤ 32 MB) / `GET /api/v3/files/upload_url` (≤ 650 MB) | desactivado por defecto |
| Estado de análisis | `GET /api/v3/analyses/{id}` | tras subida |
| Comportamiento | `GET /api/v3/files/{sha256}/behaviour_summary` | según licencia; se tolera 403/404 |

Campos extraídos de `data.attributes`: `sha256, sha1, md5, meaningful_name, names,
type_description, size, last_analysis_date, last_analysis_stats{malicious, suspicious,
undetected, harmless, timeout, type-unsupported}, last_analysis_results{engine:{category,
result}}, popular_threat_classification{suggested_threat_label, popular_threat_category,
popular_threat_name}, reputation, tags, signature_info`.

## Limitaciones

1. **Modelo por equipo (decisión del proyecto, 2026-12-07)**: cada equipo con Santalla instalado
   consulta VirusTotal con **su propia clave gratuita**, igual que hoy lo hace cualquier usuario
   de forma individual; no hay clave ni servidor compartido del editor. El conector se activa
   solo al introducir la clave en ese equipo (GUI → Configuración o `santalla vt set-key`) y
   respeta la cuota pública de esa clave. Nota de riesgo, para la decisión comercial: los
   términos de la API pública dicen que no debe usarse en productos/servicios comerciales;
   la responsabilidad de cada clave recae en su titular. Mismo modelo para abuse.ch
   (MalwareBazaar, ThreatFox, URLhaus) con la Auth-Key gratuita de cada equipo.
2. **Cuotas de la API pública**: 4 peticiones/minuto, 500/día, 15.5 K/mes (valores por
   defecto configurables; la API devuelve 429 `QuotaExceededError`).
3. Un hash desconocido para VT no dice nada sobre su benignidad.
4. Las detecciones de motores de terceros tienen falsos positivos y nombres
   inconsistentes; se usan como *una* señal en la puntuación.
5. Subir un archivo lo hace visible a la comunidad de VT de pago (incluido
   descargable por suscriptores): por eso la subida exige autorización explícita y una
   política que excluye documentos, ofimática, PDF, correo, archivos de usuario, etc.
6. `behaviour_summary` y otras relaciones pueden requerir licencia premium.
7. **VirusTotal AI (VTAI / Code Insight)**: útil como herramienta de analista en el
   laboratorio (p.ej. con Claude Code) para explicar muestras. No se integra en el
   cliente: sus términos no autorizan explícitamente su redistribución en un antivirus
   comercial y su salida no es determinista. Se evaluará en fase 3 solo como asistente
   del *Threat Intelligence Manager*, con aprobación humana.

## Gestión de API implementada (`Santalla.Intel.VirusTotal`)

* Clave cifrada con DPAPI (`SecretStore`), nunca en texto plano ni en logs.
* `RateLimiter` de ventana deslizante (por minuto y por día), persistente en SQLite.
* Reintentos con *backoff* exponencial solo en 5xx/timeout; 429 → se encola.
* Caché: `VirusTotalReports` con caducidad según riesgo
  (malicioso 30 días, limpio/desconocido 3 días, sospechoso 1 día).
* Cola `PendingLookups` cuando no hay cuota o red; se procesa después.
* Registro de errores en `logs/` y tabla `IntelErrors`.
* Interfaz `IReputationProvider` común para otras fuentes (MalwareBazaar ya la implementa).
