# COMMERCIALIZATION — Cómo puede comercializarse Santalla AV sin costos adicionales

Estado: 2026-12-08, Fase A. **No es asesoramiento legal.** Este documento no afirma que el producto esté autorizado para la distribución comercial: enumera las condiciones verificadas y lo que falta revisar.

## 1. Separación de componentes

### A. Núcleo propietario Santalla (código original, comercializable)

| Componente | Proyecto |
|---|---|
| GUI | `Santalla.App` |
| CLI | `Santalla.Cli` |
| Servicio y protección (tiempo real, procesos, persistencia, ransomware, red, canal IPC) | `Santalla.Service`, `Santalla.Protection` |
| Motor propio: orquestador, puntuación y correlación, heurística PE y de scripts, Authenticode, extracción ZIP | `Santalla.Engine` |
| Datos, cuarentena, actualizador y paquetes firmados | `Santalla.Data`, `Santalla.Quarantine`, `Santalla.Updater` |
| Threat Intelligence Manager (validación de reglas, aprobación humana) | `Santalla.IntelManager` |
| Conectores, perfil de uso y licencias de fuentes | `Santalla.Intel`, `Santalla.Feeds`, `Santalla.Core` |
| Reglas YARA propias y 46 reglas heurísticas | `rules/yara/santalla`, `DefaultBehaviorRules` |
| Gestión de licencias propias (pendiente, Fase F) | — |

### B. Componentes externos (cada uno con su licencia)

| Componente | Licencia | Cómo se usa | Obligaciones |
|---|---|---|---|
| .NET 10 runtime (autocontenido) | MIT | Se distribuye con el producto | Conservar los avisos MIT |
| Microsoft.Data.Sqlite, System.Management, ProtectedData, Hosting.WindowsServices, ServiceController | MIT | Paquetes NuGet | Conservar los avisos MIT |
| SQLitePCLRaw / SQLite | Apache-2.0 / dominio público | Nativo | Aviso Apache |
| YARA 4.6 (`yara64`, `yarac64`) | BSD-3-Clause | Proceso separado | Incluir el aviso de copyright (`licenses/YARA-NOTICE.txt`) |
| ClamAV 1.5.5 (`clamd`, `freshclam`, `clamscan`) | GPL-2.0, con excepción OpenSSL; libclamunrar con licencia UnRAR | **Proceso separado sin modificar**, comunicación por TCP local | Ver §3 |
| Bases de firmas y reglas de terceros | Según `COMMERCIAL_FEEDS.md` | Cada equipo las descarga del proveedor | Atribución donde corresponda; nunca se redistribuyen si sus términos no lo permiten |

**La licencia del código no autoriza la comercialización de los datos descargados.** Cada fuente tiene sus propios términos: el perfil `Commercial` solo activa las que permiten claramente el uso comercial.

## 2. Perfiles de uso (implementado)

* `Commercial` es el perfil por defecto en instalaciones nuevas (`install.ps1 -Profile Commercial`). Solo activa fuentes `APPROVED` o `APPROVED_WITH_ATTRIBUTION`.
* Las fuentes `DIRECT_DOWNLOAD_ONLY` y `PENDING_REVIEW` (ClamAV oficial, SaneSecurity) solo se activan si el usuario lo decide en su equipo.
* VirusTotal pública, MalwareBazaar, ThreatFox, URLhaus y VirusShare no se activan nunca en el perfil comercial.
* `PersonalResearch` es para uso personal no comercial.

## 3. ClamAV y la GPL-2.0

* Santalla no enlaza `libclamav`. Se comunica con `clamd` por un socket TCP local (INSTREAM), como programa independiente.
  * La FAQ de la GPL trata los programas que se comunican por sockets o tuberías como "agregación" y no como obra derivada.
  * La cita no se pudo volver a descargar de gnu.org durante la verificación: hay que confirmarla.
* Si se distribuyen los binarios de ClamAV dentro del paquete hay que:
  * incluir el texto de la GPL-2.0 y los avisos de terceros (`COPYING*`, UnRAR, OpenSSL, libcurl, zlib…);
  * ofrecer el código fuente correspondiente, o una oferta escrita válida durante 3 años (GPLv2 §3);
  * no modificar ni enlazar los binarios en proceso.
  * Hoy el paquete incluye un aviso con el enlace al repositorio de Cisco-Talos. **Falta** copiar los `COPYING*` completos y ofrecer el código fuente de la versión exacta: pendiente para la Fase F.
* Alternativa sin obligaciones de distribución: no incluir ClamAV en el paquete comercial y permitir que el usuario lo instale por su cuenta.
  * Santalla funciona sin ClamAV, con el motor propio, YARA y las fuentes aprobadas.
* "ClamAV" es una marca de Cisco: no usarla en el nombre ni en la publicidad del producto.

## 4. Firma de código sin certificado de pago

**No se compra ningún certificado.** Lo implementado y su alcance real:

| Mecanismo | Qué garantiza | Qué NO garantiza |
|---|---|---|
| `manifest.json` (SHA-256 de cada archivo), generado por `publish.ps1` | El instalador detecta paquetes dañados o alterados. La reparación repone archivos modificados. El servicio comprueba el programa al arrancar (`santalla verify`). | No prueba quién creó el paquete: quien lo modifique puede regenerar el manifiesto |
| `SantallaAV-<versión>-SHA256SUMS.txt` publicado junto al ZIP | El usuario puede comprobar la descarga con `Get-FileHash` si obtiene los hashes por un canal de confianza (p. ej. la página del repositorio) | Igual que arriba |
| Paquetes de inteligencia firmados con ECDSA P-256 (clave privada protegida con DPAPI en el Manager) | Autenticidad e integridad de las actualizaciones de firmas y reglas; versión monótona contra *rollback* | No es una firma Authenticode: Windows no la reconoce |
| Compilación determinista (`Deterministic`, `ContinuousIntegrationBuild`) | Permite reproducir y comparar binarios a partir del mismo código y SDK | Reproducibilidad completa sin verificar entre equipos distintos |

**Advertencias que mostrará Windows**: los ejecutables **no** tienen firma Authenticode de un editor reconocido.
* Al descargar el ZIP desde Internet, SmartScreen puede mostrar "Windows protegió su PC" ("editor desconocido") hasta que el archivo gane reputación.
* El control de cuentas de usuario mostrará "Editor: desconocido".
* Algunos antivirus pueden tratar con más sospecha binarios sin firma.
* El producto **no** afirma tener un editor verificado.

Alternativas de coste cero evaluadas:
* Un certificado autofirmado solo sirve en equipos que lo instalen como raíz de confianza, lo que no es aceptable para clientes.
* Azure Trusted Signing es de pago.
* Los programas gratuitos para proyectos de código abierto (p. ej. SignPath Foundation) exigen publicar el código bajo licencia OSI, lo que es incompatible con un núcleo propietario.

## 5. Minifiltro de kernel, ELAM y Windows Security Center

| Capacidad | Requisito | Coste cero |
|---|---|---|
| Controlador minifiltro en equipos de producción | Firma de Microsoft (Partner Center: certificado EV + firma de atestación o certificación HLK) | **No** |
| ELAM / Antimalware-PPL / ETW Threat-Intelligence | Membresía MVI | **No** |
| Registro como antivirus en Windows Security Center | API privada que exige NDA y acuerdo MVI, Trusted Signing (de pago) y certificación independiente en los últimos 12 meses | **No** |

Por eso Santalla funciona como **producto complementario** de Microsoft Defender, al que nunca desactiva. La arquitectura mantiene el punto de extensión `IDetectionEngine`/`ProtectionHost` para incorporar más adelante un controlador firmado sin reescribir el motor. No hay ningún "falso minifiltro".

## 6. Modelos de monetización (evaluación)

| Modelo | Contenido | Viabilidad a coste cero | Notas |
|---|---|---|---|
| Gratuito | Análisis bajo demanda, tiempo real en modo usuario, fuentes aprobadas, cuarentena, historial | Sí | La protección esencial nunca queda detrás de un pago |
| Gratuito con publicidad propia | Un espacio discreto **solo en el panel principal**, con contenido propio estático o descargado del canal de actualización | Sí, sin SDK de terceros ni seguimiento | Nunca en alertas, cuarentena, análisis, notificaciones críticas ni pantallas de seguridad. Sin datos personales. **No implementado** |
| Pro (licencia de pago) | Funciones originales de Santalla: informes avanzados, políticas avanzadas, consola autohospedada para varios equipos, automatización, auditoría, administración de reglas, soporte | Sí | La licencia valida solo funciones propias, nunca fuentes de terceros |

## 7. Licencias propias sin servidor (diseño, Fase F)

* Archivo de licencia JSON firmado con ECDSA P-256 por el editor, con la misma infraestructura que los paquetes de inteligencia.
  * Campos: titular, tipo (gratuita / Pro / equipo / organización), número de equipos, funciones, caducidad e identificador.
* Validación **sin conexión** con la clave pública incluida en el programa.
* Activación offline: el usuario importa el archivo. Renovación manual: se importa un archivo nuevo.
* Opcionalmente, vinculación a un identificador de equipo calculado localmente (no se envía a ningún servidor).
* Sin servidor de licencias ni pagos recurrentes de infraestructura.

## 8. Inventario de obligaciones (resumen)

| Elemento | Obligación | Estado |
|---|---|---|
| Avisos MIT/Apache/BSD de dependencias | Incluir en `licenses/` | Parcial: YARA y ClamAV; faltan los NuGet (Fase F) |
| GPL-2.0 de ClamAV | Texto, avisos de terceros, código fuente u oferta escrita | Pendiente (Fase F) o excluir ClamAV del paquete |
| CC BY / CC BY-SA / DRL de reglas YARA | Conservar autor, fuente y licencia de cada regla | Implementado (metadatos por regla en el paquete) |
| Apache-2.0 de LOLDrivers | Aviso si se redistribuye (hoy solo descarga directa) | OK |
| SaneSecurity | Sin redistribución; correo de cortesía | Solo descarga directa con activación del usuario |
| VirusTotal pública, abuse.ch MB/TF/URLhaus, VirusShare | Prohibidos o no autorizados para uso comercial | Excluidos del perfil comercial |
| abuse.ch §7.3 | No entrenar modelos de IA con sus datos sin consentimiento | Aplicado como regla de la Fase D (ML) |

## 9. Confirmación de costos

Todo lo desarrollado hasta ahora se compila, prueba y ejecuta con herramientas gratuitas:
* .NET SDK, YARA, ClamAV, SQLite y xUnit.
* Fuentes de datos gratuitas.

No hay suscripciones, APIs de pago, servicios en la nube, certificados ni servidores. Las capacidades que exigirían pagar se documentan arriba como limitaciones: minifiltro, ELAM, registro en Security Center, firma Authenticode, uso comercial de VirusTotal y de abuse.ch.
