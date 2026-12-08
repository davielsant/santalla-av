# Base de detección de Santalla AV — inventario, auditoría y comparativa

Datos medidos el 2026-12-08 sobre la instalación de laboratorio completa (`.lab\client`, todas las fuentes descargadas).
Las bases de cada equipo se descargan **en ese equipo** desde la fuente original; Santalla no redistribuye bases de terceros.

## 1. Qué contiene

**Total: ≈ 47,0 millones de firmas locales**, más reglas YARA, heurística y consultas de reputación en línea.

| # | Componente | Firmas | Qué detecta (función) | Origen | Actualización |
|---|---|---:|---|---|---|
| 1 | ClamAV oficial `main.cvd` | 3 287 027 | Base histórica de Cisco Talos (ver desglose §1.1) | CDN oficial de ClamAV (freshclam) | Rara vez (versión 63, dic-2025) |
| 2 | ClamAV oficial `daily.cvd` | 355 834 | Amenazas recientes; se publica varias veces al día | CDN oficial (freshclam) | Cada 1 h (máximo que permite el CDN) |
| 3 | ClamAV oficial `bytecode.cvd` | 80 | Programas de detección (desempaquetadores, formatos complejos) | CDN oficial | Cada 1 h |
| 4 | SaneSecurity (17 bases) | 11 168 | Macros Office maliciosas, URL maliciosas en documentos, adjuntos maliciosos, JS/archivos peligrosos dentro de comprimidos, hashes de malware y herramientas filtradas (HackingTeam) | Réplica pública de SaneSecurity | Cada 6 h |
| 5 | R-fx Linux Malware Detect (`rfxn.hdb`/`.ndb`) | 47 759 | Web shells PHP, malware de servidores Linux, kits de phishing | rfxn.com | Cada 6 h |
| 6 | VirusShare | 43 319 290 | MD5 de muestras de malware conocidas (coincidencia exacta) | virusshare.com, 512 listas | Cada 24 h (solo listas nuevas) |
| 7 | LOLDrivers | 2 229 | SHA-256 de drivers maliciosos (340) y vulnerables usados para "Bring Your Own Vulnerable Driver" (1 993 drivers en total con variantes) | loldrivers.io | Cada 24 h |
| 8 | YARA — YARAify | 1 881 | Familias de malware (reglas de la comunidad), validadas contra 3 000 archivos legítimos | abuse.ch YARAify, vía el Manager | Paquete firmado cada 4 h |
| 9 | YARA — Santalla | 8 reglas (4 unidades) | Herramientas de ataque, ransomware, scripts maliciosos, archivos de prueba | Propias | Con el programa |
| 10 | Heurística | 46 reglas + analizador PE | Scripts (33: descargas, ofuscación, desactivar defensas, borrar copias de seguridad…) y ejecutables (13: empaquetadores, doble extensión, secciones anómalas…) | Propias | Con el programa |
| 11 | Authenticode | — | Firma digital válida / alterada / ausente (confianza y detección de manipulación) | Windows | — |
| 12 | Feodo Tracker | 5 IOC | IP de servidores de control de botnets bancarias | abuse.ch (sin clave) | Cada 1 h |
| 13 | MalwareBazaar · ThreatFox · URLhaus | 0 (inactivas) | Hashes de malware de los últimos días, IOC y URL de distribución | abuse.ch, **requieren Auth-Key gratuita por equipo** | Cada 1 h al configurarlas |
| 14 | VirusTotal (en línea) | — | Reputación de un hash con ~70 motores | API gratuita por equipo (500/día, 4/min) | Bajo demanda, con caché; **sin clave configurada** |

### 1.1 Desglose de ClamAV oficial (3,64 M)

| Tipo | Firmas | Función |
|---|---:|---|
| Hash de sección PE (`.mdb`/`.msb`) | 2 670 865 | Una sección concreta de un ejecutable: detecta la muestra aunque cambien otras partes |
| Hash de archivo completo (`.hdb`/`.hsb`) | 542 031 | Coincidencia exacta del archivo |
| Firmas lógicas (`.ldb`) | 322 437 | Combinaciones de patrones con condiciones: las más resistentes a variantes |
| Patrones de contenido (`.ndb`) | 106 070 | Secuencias de bytes con comodines |
| Otros | ≈ 2 300 | Phishing (`.pdb`/`.wdb`), contenedores, certificados, iconos, tipos de archivo, listas blancas de falsos positivos (998) |

## 2. Cómo se actualiza

El servicio ejecuta un planificador (`santalla feeds status` muestra el estado). Cada fuente tiene su intervalo,
falla de forma aislada y nunca bloquea a las demás. Cada base de ClamAV se **valida con clamscan antes de instalarse**
y clamd se recarga después. Las reglas YARA y los hashes de abuse.ch **no se instalan directamente**: pasan por el
Manager (validación sintáctica, rendimiento, falsos positivos contra archivos legítimos y aprobación humana) y llegan
como paquete firmado (ECDSA P-256) con reversión automática si la verificación posterior falla.

## 3. Auditoría de duplicados (2026-12-08)

Comparación exacta de hashes y de cuerpos de firma entre todas las bases.

| Comprobación | Resultado | Decisión |
|---|---|---|
| Bases no oficiales que no detectan nada | **13 bases**: `winnow_*` (4) y `winnow_extended_malware_links` solo contienen EICAR / "winnow test"; `doppelstern*` y `crdfam` solo un aviso de base discontinuada ("is dead", "No Longer Distributed"); `malware.expert*` (4) solo publicidad ("buy subscription") | **Retiradas** (se borran de las instalaciones existentes en la próxima actualización) |
| ClamAV oficial (MD5) ∩ VirusShare | 58 851 de 540 209 (10,9 % de ClamAV; 0,14 % de VirusShare) | Se mantienen: el ahorro sería < 1 MB y la coincidencia en dos fuentes es justo la **corroboración** que exige la regla para archivos firmados |
| `rfxn.hdb` ∩ (VirusShare + oficial) | 7 211 de 45 386; **84 % exclusivas** | Se mantiene |
| Resto de bases de hashes (SaneSecurity, LOLDrivers) | 86–100 % exclusivas | Se mantienen |
| Firmas de contenido repetidas entre bases | 312 de 3 107 686 (0,01 %): `rfxn.ndb` 168 y `sanesecurity.ftm` 144 repiten firmas oficiales | Se mantienen (efecto nulo; editar bases de terceros rompería su actualización) |
| YARA con lógica idéntica y distinto nombre | 12 (0,6 %), p. ej. `FakeTorrent_Stealer_Win64` = `BubbleGym_Stealer_Win64` | El Manager **descarta ya** al importar reglas con lógica idéntica a otra |
| YARA con las mismas cadenas y otra condición | 24 | Se mantienen: la condición distinta cambia lo que detectan |
| Heurística | 0 patrones repetidos | — |

**Conclusión:** la redundancia real es mínima. Lo que sí parece "repetido" entre capas (un mismo malware detectado por
hash, por ClamAV y por YARA) es intencionado: cada capa tiene otra función (coincidencia exacta → patrón de bytes →
familia → comportamiento desconocido) y la coincidencia de dos fuentes independientes es lo que evita falsos positivos.

## 4. Efectividad frente a amenazas actuales (evaluación honesta)

**Bien cubierto:** malware conocido y extendido (ClamAV `daily` se actualiza varias veces al día), macros y scripts
maliciosos (SaneSecurity + heurística), drivers BYOVD (LOLDrivers, al día), web shells (rfxn) y muestras ya catalogadas
(VirusShare).

**Débil:**
* **Malware nuevo o a medida (zero-day):** las listas de hashes solo detectan archivos idénticos; cambiar 1 byte las evade.
  VirusShare es sobre todo histórico.
* **Empaquetado / polimórfico / sin archivo (en memoria):** no hay emulación avanzada, aprendizaje automático en la nube
  ni interceptación en kernel (ver MINIFILTER.md); el monitor de tiempo real es de modo usuario.
* **Lo más reciente de abuse.ch (MalwareBazaar, ThreatFox, URLhaus) está inactivo** hasta configurar su Auth-Key gratuita,
  y VirusTotal hasta configurar su clave.

**Medido en este proyecto:** 0 falsos positivos en 1 042 archivos legítimos de Windows tras las correcciones. Falso
positivo real encontrado en uso: ClamAV `Win.Virus.Expiro` sobre `wpscloudsvr.exe` de WPS Office (firma digital
válida) → corregido con la regla de corroboración. **No medido:** tasa de detección sobre un corpus de malware actual
(requiere una VM de laboratorio aislada; nunca en este equipo).

## 5. Comparativa con antivirus populares

| | Santalla AV | Microsoft Defender / comerciales (Bitdefender, Kaspersky, ESET…) |
|---|---|---|
| Firmas locales | 47 M (dominadas por hashes exactos) | El número no es comparable: usan firmas genéricas, emulación y la nube |
| Nuevas muestras analizadas | Las que publican las fuentes gratuitas | Cientos de miles al día con telemetría de millones de equipos |
| Detección en la nube / ML | Solo VirusTotal por hash (si hay clave) | Sí, en tiempo real |
| Tiempo real | Modo usuario (FileSystemWatcher, WMI) | Controlador de kernel (minifiltro), AMSI, protección contra exploits |
| Pruebas independientes | Ninguna | AV-TEST / AV-Comparatives las evalúan; los mejores rondan el 99–100 % |
| Coste | 0 | Defender incluido en Windows; comerciales de pago |

**Posicionamiento realista:** Santalla AV es una **capa complementaria** (segunda opinión con bases abiertas, auditable y
sin coste), no un sustituto de Microsoft Defender. Por eso nunca lo desactiva y está diseñado para convivir con él.
Las bases de ClamAV, que son el núcleo de su detección por contenido, rinden históricamente bastante por debajo de los
productos comerciales con malware de Windows reciente.

## 6. Mejoras gratuitas con más impacto

1. Configurar la **Auth-Key gratuita de abuse.ch** en cada equipo (`santalla abusech set-key`): activa MalwareBazaar,
   ThreatFox y URLhaus, que son las fuentes más recientes del conjunto.
2. Configurar la **clave gratuita de VirusTotal** (`santalla vt set-key`): reputación con ~70 motores para lo desconocido.
3. Añadir **YARA-Forge "core"** en el Manager (ya soportado): reglas curadas de muchos autores, más mantenidas que YARAify;
   el filtro de lógica idéntica evita duplicados con YARAify.
