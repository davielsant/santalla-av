# Fuentes de inteligencia y Threat Intelligence Manager

## Estado de cada fuente (coste cero)

| Fuente | Integración | Clave | Comercial | Estado |
|---|---|---|---|---|
| ClamAV oficial (main/daily/bytecode) | `clamd` + `freshclam` por equipo | no | sí (cada equipo descarga; no se redistribuye) | ✅ probado: 3 642 941 firmas |
| YARA propias (`rules/yara/santalla`) | compiladas en el cliente | — | sí | ✅ 4 archivos, 8 reglas |
| YARAify / YARAhub | `IntelManager` → validación → paquete compilado | no | CC0 (plataforma); **cada regla con su licencia** → filtro | ✅ probado: 1 881 reglas en producción de laboratorio |
| Feodo Tracker | IOC IP:puerto de C2 | no | CC0 | ✅ probado |
| MalwareBazaar | hashes recientes (48 h) + consulta por hash | Auth-Key gratuita | **de pago** (Spamhaus) | ⚙ implementado, requiere clave + `abusech ack-noncommercial` |
| ThreatFox | IOC (hash/URL/dominio/IP) | Auth-Key | **de pago** | ⚙ implementado, ídem |
| URLhaus | URL de distribución de malware | Auth-Key | **de pago** | ⚙ implementado, ídem |
| VirusTotal v3 | reputación por hash bajo demanda | API key | API pública **no comercial** | ⚙ implementado; sin clave en este equipo |

Condiciones de abuse.ch consultadas el 2026-12-07 (Terms of Use, vigentes desde 4-nov-2025): uso
comercial de MalwareBazaar, URLhaus y ThreatFox puede requerir suscripción de pago gestionada por
Spamhaus; Feodo Tracker, SSL Blacklist y YARAify son CC0 para uso comercial y no comercial. Además
prohíben la recolección masiva automatizada fuera de lo permitido: el Manager descarga los volcados
"recent" una vez por ejecución, no navega ni recorre páginas.

## Flujo del Manager (equipo editor/laboratorio)

```
santalla --home <dir-manager> intel fetch            # descarga, normaliza, deduplica, caduca
santalla --home <dir-manager> intel promote          # hashes validados → firmas (descarta los del corpus benigno)
santalla --home <dir-manager> intel validate-yara    # sintaxis + rendimiento + corpus benigno + laboratorio
santalla --home <dir-manager> intel rules --state Validated
santalla --home <dir-manager> intel approve <id…> --by <analista>   # SIEMPRE humano
santalla --home <dir-manager> intel keygen           # una sola vez; la pública va a los clientes
santalla --home <dir-manager> intel package --publish \\servidor\santalla-updates
```

Clientes:

```
santalla update trust signing-public.pem
santalla update channel \\servidor\santalla-updates
santalla update check            # o desde la GUI → Actualizaciones
```

El canal es una carpeta (local o compartida) o una URL HTTPS estática: distribución sin coste.
Los clientes con canal de carpeta escriben `status\<equipo>.json`; el Manager los recoge con
`intel endpoints` para el panel de sincronización.

## Por qué las reglas de terceros viajan compiladas

Los textos de reglas YARA comunitarias contienen fragmentos de malware en claro. Microsoft Defender
los detecta (comprobado: `Trojan:PowerShell/AmsiScanBypass.C`, `TrojanDownloader:SH/SAgent.B!MTB`…) y
bloquea los archivos temporales que `yarac` necesita. Por eso:

* El Manager compila las reglas aprobadas y el paquete firmado incluye `yara.yarc` + metadatos
  (nombre, fuente, licencia, SHA-256 del texto). **El cliente nunca escribe texto de reglas de terceros.**
* Las reglas propias se escriben con cadenas escapadas (`\xNN` / hexadecimal) y no se autodetectan.
* En el Manager, un bloqueo del archivo temporal se trata como error de entorno: la regla queda
  *Proposed* (no se rechaza). En el equipo de laboratorio, el administrador puede decidir añadir una
  exclusión de Defender para su carpeta de trabajo; Santalla nunca lo hace por sí mismo.

## Estados de un indicador o regla

`Proposed → Validated → Approved → Active`; además `Rejected`, `FalsePositive`, `Expired`.
Un falso positivo confirmado no se reactiva aunque el feed vuelva a enviarlo.
