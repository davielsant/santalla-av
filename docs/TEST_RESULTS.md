# TEST_RESULTS — Resultados reales de pruebas por versión

Solo se anotan resultados ejecutados de verdad. Lo no medido se marca como tal.

## v0.2.0 — Fase A (2026-12-08)

### Compilación y pruebas automatizadas

| Prueba | Resultado |
|---|---|
| `dotnet build Santalla.sln --no-incremental` (Debug) | 0 avisos, 0 errores |
| `dotnet test` con el servicio instalado y en marcha | **87/87** en verde (≈ 20–30 s) |
| Contaminación por el servicio real | Eliminada. Antes fallaban 3 de 72: el servicio ponía en cuarentena las muestras de `%TEMP%`. Ahora las pruebas usan `.lab\test-runs` y una regla YARA exclusiva de la suite |

Pruebas nuevas en esta fase:
* `PathSecurityTests`: binarios de sistema confiables, archivo propio no confiable, *junctions*, rutas UNC, relativas y con `..`.
* `LicensingTests`: perfil comercial, activación por el usuario y migración de instalaciones existentes.
* `ServiceChannelTests`:
  * órdenes administrativas rechazadas a un usuario sin elevación;
  * análisis ejecutado por el servicio;
  * aislamiento solo tras confirmación del servicio;
  * runtime cliente de solo lectura (`SQLITE_READONLY`);
  * validación de la configuración.
* `IntegrityTests`: archivo modificado, ausente o fuera de la carpeta; `quick_check` de las bases.
* `ProtectionTests`: un señuelo ajeno fuera de las carpetas protegidas no abre incidentes.

### Instalación real en el equipo de desarrollo (Windows 10 Pro 19045)

| Comprobación | Resultado |
|---|---|
| Actualización 0.1.0 → 0.2.0 con `install.ps1` (UAC) | El primer intento falló: `New-Item -Force` sobre la clave HKLM existente devolvió "Requested registry access is not allowed". Se corrigió y el segundo intento terminó bien. El paquete se verificó contra el manifiesto (710 archivos) |
| ACL `C:\ProgramData\SantallaAV` | `Usuarios:(RX)`, `Administradores:(F)`, `SYSTEM:(F)`. `settings.json` heredado (RX) |
| Escritura de `settings.json` y `db\santalla.db` como usuario sin elevar | **Denegada** |
| `sc qprivs SantallaAV` | 10 privilegios (Backup, Restore, Debug, Impersonate, ChangeNotify, CreateGlobal, IncreaseQuota, AssignPrimaryToken, Security, Audit) |
| Servicio tras la actualización | En marcha: 2 raíces vigiladas, procesos por traza de kernel WMI, persistencia, manipulación, ransomware (9 señuelos) y red activos |
| Integridad al arrancar (servicio) | "Integridad: programa y bases verificados" |
| `santalla status` (usuario) | Modo `Client`, perfil `PersonalResearch` (migrado automáticamente), tiempo real ACTIVO |
| `santalla whitelist add` (usuario sin elevar) | Rechazado: "requiere un administrador" (código 1) |
| `santalla scan <archivo>` (usuario) | Ejecutado por el servicio en 0,4 s |
| `santalla verify` | 710 archivos del manifiesto y 5 bases: correcto |
| GUI (usuario, modo cliente), navegación automatizada por UI Automation | Configuración 38 ms, Cuarentena 298 ms, Panel 12 ms; siempre `Responding=True` |
| Hallazgo durante la prueba | El panel mostraba **54 amenazas pendientes falsas**: los señuelos de las pruebas en `.lab` disparaban alertas críticas en el servicio real. Se corrigió (señuelos ajenos solo en carpetas protegidas) y se añadió "Marcar alertas abiertas como revisadas" |
| Reparación real (`install.ps1 -Repair`) | Se alteró a propósito `licenses\YARA-NOTICE.txt`: `santalla verify` → "modificado licenses\YARA-NOTICE.txt" (código 4). `-Repair` → "1 archivos dañados", servicio en marcha. `verify` → correcto (código 0) |
| Disponibilidad del canal tras actualizar | Antes, la GUI y la CLI veían el servicio como caído durante varios minutos mientras clamd cargaba firmas. Con el canal abierto desde el arranque, responde a los **2 s** |
| Cierre de alertas de las pruebas | `santalla incidents close --path D:\...\.lab` (administrador): 131 alertas cerradas. Las 8 alertas reales abiertas se conservaron para revisión |
| **Falsos positivos reales** | `Porcupine.Phishing.52077.UNOFFICIAL` (base de terceros de SaneSecurity) sobre el ZIP de distribución propio. `{HEX}php.webshell.antichat.832.UNOFFICIAL` (R-fx) sobre `v4.25.2.tar.gz`, un paquete de reglas WAF de otro proyecto del usuario. Ambos acabaron en cuarentena con 86/100. Corrección: una firma `.UNOFFICIAL` sola da Sospechoso (`ClamAvUnofficialWeight` = 60) y necesita otra evidencia. El perfil comercial ya no activa esas bases |
| Mensaje engañoso detectado | Durante el arranque, `service status` decía "protección activa · raíces 0". Corregido en el código (estado `Starting`; la GUI solo muestra verde con los monitores en marcha). **Pendiente de desplegar** en la próxima instalación |
| Publicación con el servicio en marcha | El primer `publish.ps1` falla casi siempre por archivos bloqueados: el servicio analiza las DLL recién escritas en `dist\`. El segundo intento funciona. Pendiente: tiempo real más eficiente en la Fase B |

### Consumo de recursos (medido, servicio recién arrancado)

| Proceso | Memoria de trabajo | Privada |
|---|---:|---:|
| `SantallaService` | 119 MB | 64 MB |
| `clamd` (3,6 M firmas oficiales + no oficiales) | 973 MB (pico observado 1 873 MB durante la recarga) | 996 MB |

### No probado todavía

* El reinicio del equipo con el servicio 0.2.0.
* `uninstall.ps1` en el equipo real.
* La instalación limpia con perfil `Commercial` en una máquina sin datos previos.
* La GUI elevada: reinicio como administrador y operaciones administrativas desde la interfaz.
* La tasa de detección sobre malware real: requiere una VM aislada, nunca este equipo.
