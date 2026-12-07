# Evaluación: controlador Windows Minifilter (Fase 4)

Estado: **evaluado, no implementado.** Es el único componente del proyecto que no puede hacerse con coste cero.

## Qué aporta frente al monitor actual

| | Monitor de usuario (actual) | Minifiltro de kernel |
|---|---|---|
| Momento | Después de escribir/crear el archivo (FileSystemWatcher) | Antes de abrir/ejecutar (`IRP_MJ_CREATE`, `IRP_MJ_ACQUIRE_FOR_SECTION_SYNCHRONIZATION`) |
| Bloqueo | No puede impedir la primera ejecución; aísla después | Puede denegar la apertura o el mapeo para ejecución |
| Pérdida de eventos | Posible (desbordamiento del búfer, procesos muy breves con sondeo WMI) | No |
| Atribución al proceso | Aproximada (Restart Manager, E/S por proceso) | Exacta (PID solicitante) |
| Ransomware | Señuelos + tasa de cambios, alerta | Puede bloquear escrituras del proceso culpable en tiempo real |
| Autoprotección | ACL | Puede impedir que se manipulen sus propios archivos y procesos |

## Diseño propuesto

* Controlador `SantallaFlt.sys` (C, WDK, modelo Filter Manager), altitud en el rango **FSFilter Anti-Virus (320000–329999)**,
  asignada gratuitamente por Microsoft a petición.
* Puerto de comunicación (`FltCreateCommunicationPort`) con el servicio `SantallaService`: el controlador envía
  `{pid, ruta, operación}` y espera el veredicto con tiempo límite (p. ej. 3 s; al vencer, se permite para no
  bloquear el sistema). El análisis sigue en el servicio (.NET); el kernel solo intercepta y cachea veredictos
  por `FileId + USN`.
* Exclusiones en el kernel para rutas y procesos de confianza (paginación, Defender, el propio servicio).
* Protección de procesos con `ObRegisterCallbacks` para que malware de usuario no pueda terminar el servicio.
* Coexistencia: no se registra como antivirus en Seguridad de Windows (Defender sigue activo); si se quisiera,
  hace falta el programa **Microsoft Virus Initiative (MVI)** y el controlador ELAM.

## Requisitos y costes (no gratuitos)

| Requisito | Coste aproximado | Notas |
|---|---|---|
| Certificado de firma de código **EV** | 250–600 USD/año | Obligatorio para registrarse en el Hardware Dev Center |
| Cuenta Microsoft Partner Center / Hardware Dev Center | sin coste adicional (requiere el EV) | Firma por *attestation* de Microsoft; sin ella Windows 10/11 no carga el controlador (salvo modo de pruebas) |
| Pruebas HLK (para firma de Windows Hardware Compatibility) | tiempo/hardware | Necesarias para distribución amplia; la firma por *attestation* basta para empezar |
| Altitud de minifiltro | gratis | Solicitud a `fsfcomm@microsoft.com` |
| MVI + ELAM (opcional) | requisitos de membresía (pruebas independientes AV-Test/AV-Comparatives, de pago) | Solo para integrarse como antivirus registrado |
| WDK / Visual Studio Community | gratis | Licencia Community limitada para organizaciones grandes |

El proyecto establece "no instalar controladores sin firma": por eso no se entrega un `.sys` sin firmar ni se
propone el modo de pruebas (`bcdedit /set testsigning on`), que además debilita la seguridad del equipo.

## Recomendación

Mantener el monitor de usuario como protección por defecto y abordar el minifiltro cuando exista presupuesto
para el certificado EV. Orden sugerido: (1) prototipo en VM con modo de pruebas solo en laboratorio,
(2) firma por *attestation*, (3) protección de procesos, (4) bloqueo de ejecución, (5) bloqueo de escrituras ante ransomware.
