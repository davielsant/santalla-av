# Fuentes de inteligencia y Threat Intelligence Manager

## Modelo

* **Por equipo** (cliente/servicio, `santalla feeds …`): fuentes de firmas ya curadas por su proveedor que cada
  instalación descarga directamente y de forma gratuita, con sus propias claves cuando la fuente las pide.
  No hay servidor del editor ni redistribución de esos datos.
* **Manager** (equipo del editor/laboratorio, `santalla intel …`): reglas YARA comunitarias, que sí deben
  validarse (sintaxis, falsos positivos, laboratorio) y aprobarse antes de distribuirse en paquetes firmados.

## Fuentes por equipo (medido en el laboratorio el 2026-12-07)

| Fuente | Intervalo | Clave | Resultado real |
|---|---|---|---|
| ClamAV oficial (freshclam) | 1 h (límite del CDN) | no | main 63 + daily 28204 + bytecode 339 = 3 642 941 firmas |
| ClamAV no oficiales: SaneSecurity + R-fx | 6 h | no | 31 bases, 58 940 firmas (perfil "malware"; "all" añade phishing/spam y MiscreantPunch) |
| VirusShare (MD5) | 24 h, incremental y reanudable | no | 512 listas → 43 319 290 hashes únicos en 661 MB, 21 min la primera vez |
| LOLDrivers | 24 h | no | 340 drivers maliciosos (Malicioso) + 1 993 vulnerables (Sospechoso) |
| abuse.ch Feodo Tracker | 1 h | no | IOC de C2 (los caducados se descartan) |
| abuse.ch MalwareBazaar / ThreatFox / URLhaus | 1 h | Auth-Key gratuita del equipo | implementado, sin clave en el laboratorio |
| VirusTotal (cola de consultas) | 15 min, dentro de la cuota | API key gratuita del equipo | implementado, sin clave en el laboratorio |
| Paquete Santalla firmado | 4 h | clave pública del editor | 1 881 reglas YARA validadas + 4 propias |

**Total de firmas utilizables sin Internet en el laboratorio: 47 026 377.**

### Control de falsos positivos de las listas masivas

VirusShare contiene hashes de cualquier archivo enviado como muestra; en el laboratorio coincidió con 5
archivos `.Wdf` legítimos de Windows. Por eso una coincidencia solo en una lista masiva:

* pesa 90 en contenido ejecutable (PE, scripts, documentos de Office/PDF, comprimidos) y 30 (informativa) en el resto;
* no impide que una firma digital válida (incrustada o del catálogo de Windows) rebaje el veredicto a Sospechoso.

Tras el ajuste: 0 falsos positivos en 1 042 archivos de System32\drivers y Program Files\Common Files.

## Fuentes del Manager

| Fuente | Licencia | Estado |
|---|---|---|
| YARAify / YARAhub | plataforma CC0; licencia por regla (`yarahub_license`) | probado: 1 977 aceptadas, 129 rechazadas por licencia/TLP |
| YARA-Forge (core/extended/**full**) | licencia por regla (`license`) | implementado y probado con reglas de ejemplo (imports y reglas privadas dependientes) |
| Reglas generadas (`intel propose-rule`) | propia | prueba automática: 3 muestras simuladas → regla validada |
| Reglas propias (`rules/yara/santalla`) | propia | 8 reglas |

Licencias de reglas: se aceptan permisivas, CC BY(-SA), GPL, DRL y Elastic License v2. Las NC/ND solo con
`abuseCh.acceptNonCommercialRuleLicenses = true` (obligan al autor de cada regla, no a la plataforma).

## Flujo del Manager

```
santalla --home <dir-manager> intel fetch            # YARAify, YARA-Forge, abuse.ch, Feodo
santalla --home <dir-manager> intel validate-yara    # sintaxis + rendimiento + corpus benigno + laboratorio
santalla --home <dir-manager> intel propose-rule <carpeta-muestras> --name Familia   # opcional
santalla --home <dir-manager> intel approve <id…> --by <analista>   # SIEMPRE humano
santalla --home <dir-manager> intel package --publish \\servidor\santalla-updates
```

`policy.json` en el directorio del Manager se incluye firmado en el paquete y se fusiona en la configuración
de los clientes (administración centralizada opcional; nunca puede contener claves).

## Por qué las reglas de terceros viajan compiladas

Microsoft Defender detecta los textos de reglas comunitarias (contienen fragmentos de malware) y bloquea los
archivos temporales que necesita `yarac`. El Manager compila y el paquete lleva `yara.yarc` + metadatos; los
clientes nunca escriben esos textos. En el Manager, un bloqueo deja la regla *Proposed* (no la rechaza).
