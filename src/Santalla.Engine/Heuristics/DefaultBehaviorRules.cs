using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Engine.Heuristics;

/// <summary>
/// Conjunto base de reglas heurísticas (behavior.db). Pesos deliberadamente moderados: los usos
/// administrativos legítimos (descargas, tareas programadas, claves Run) puntúan bajo y solo las
/// combinaciones típicas de malware alcanzan el umbral de Sospechoso. La heurística sola no llega
/// a Malicioso (ScoringPolicy.HeuristicCap).
/// </summary>
public static class DefaultBehaviorRules
{
    public const int Version = 4;
    private const string Scripts = ".ps1,.psm1,.psd1,.bat,.cmd,.vbs,.vbe,.js,.jse,.wsf,.wsh,.hta,.lnk,.sct";
    private const string Notes = ".txt,.html,.htm,.hta,.rtf";

    private static BehaviorRule S(string id, string pattern, int weight, string description, string types = Scripts) =>
        new(id, "script", pattern, weight, description, types, true, "santalla", Version, ValidationState.Active);

    private static BehaviorRule P(string id, int weight, string description) =>
        new(id, "pe", id, weight, description, null, true, "santalla", Version, ValidationState.Active);

    public static IReadOnlyList<BehaviorRule> All { get; } =
    [
        // --- PowerShell / scripts ---
        S("ps.encoded_command", @"(?:^|\s)-(?:e|ec|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", 30, "PowerShell con comando codificado en Base64"),
        S("ps.download", @"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\s|net\.webclient|start-bitstransfer|invoke-restmethod", 8, "Descarga de contenido remoto"),
        S("ps.iex", @"\biex\b|invoke-expression", 8, "Ejecución dinámica de código (Invoke-Expression)"),
        S("ps.download_exec", @"(?:downloadstring|downloaddata)[\s\S]{0,200}(?:\biex\b|invoke-expression)|(?:\biex\b|invoke-expression)[\s\S]{0,120}(?:downloadstring|net\.webclient)", 35, "Descarga y ejecución en memoria (download cradle)"),
        S("ps.frombase64", @"frombase64string", 8, "Decodificación Base64 en script"),
        S("ps.reflection_load", @"reflection\.assembly\]::load(?:file)?\s*\(", 20, "Carga reflexiva de ensamblados"),
        S("ps.hidden_window", @"-w(?:indowstyle)?\s+h(?:idden)?\b", 8, "Ventana oculta"),
        S("ps.exec_bypass", @"-(?:exec(?:utionpolicy)?|ep)\s+bypass", 8, "Omisión de la política de ejecución"),
        S("obf.char_concat", @"(?:\[char\]\s*0?x?[0-9a-f]+\s*[\+,]\s*){8,}", 15, "Ofuscación por concatenación de caracteres"),
        S("obf.long_base64", @"[A-Za-z0-9+/]{2000,}={0,2}", 10, "Bloque Base64 muy largo embebido"),
        // --- Manipulación de seguridad ---
        S("sec.defender_tamper", @"set-mppreference[^\r\n]*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|intrusionpreventionsystem)\s+(?:\$true|1)|add-mppreference[^\r\n]*-exclusion(?:path|process|extension)", 40, "Intento de desactivar o excluir Microsoft Defender"),
        S("sec.amsi_bypass", @"amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext", 45, "Evasión de AMSI"),
        S("sec.eventlog_clear", @"wevtutil(?:\.exe)?\s+cl\b|clear-eventlog", 25, "Borrado de registros de eventos"),
        S("sec.firewall_off", @"netsh\s+(?:adv)?firewall\s+set\s+[^\r\n]*state\s+off", 25, "Desactivación del cortafuegos"),
        S("sec.uac_bypass", @"\\ms-settings\\shell\\open\\command|fodhelper(?:\.exe)?[\s\S]{0,200}delegateexecute|eventvwr(?:\.exe)?[\s\S]{0,200}mscfile", 40, "Técnica conocida de bypass de UAC"),
        // --- Ransomware ---
        S("ransom.shadow_delete", @"vssadmin(?:\.exe)?\s+delete\s+shadows|wmic(?:\.exe)?\s+shadowcopy\s+delete|win32_shadowcopy[\s\S]{0,80}\.delete\(", 45, "Borrado de instantáneas de volumen"),
        S("ransom.recovery_disable", @"bcdedit[\s\S]{0,40}recoveryenabled\s+no|wbadmin(?:\.exe)?\s+delete\s+catalog|bcdedit[\s\S]{0,40}bootstatuspolicy\s+ignoreallfailures", 40, "Desactivación de la recuperación del sistema"),
        S("ransom.note", @"your (?:important )?files (?:have been|are|were) encrypted|(?:decrypt(?:ion)?|private) key[\s\S]{0,200}(?:bitcoin|\bbtc\b|monero|\bxmr\b|tor browser)", 35, "Texto típico de nota de rescate", Notes),
        // --- Persistencia ---
        S("persist.run_key", @"(?:reg(?:\.exe)?\s+add|new-itemproperty|set-itemproperty|regwrite)[^\r\n]*currentversion\\run(?:once)?\b", 20, "Persistencia en clave Run del registro"),
        S("persist.schtasks", @"schtasks(?:\.exe)?\s+/create", 10, "Creación de tarea programada"),
        S("persist.startup_folder", @"start menu\\programs\\startup|shell:startup", 15, "Escritura en la carpeta de inicio"),
        S("persist.wmi_subscription", @"__eventfilter|commandlineeventconsumer|__filtertoconsumerbinding", 35, "Persistencia mediante suscripción WMI"),
        S("persist.service_create", @"(?:sc(?:\.exe)?\s+create|new-service)\s", 10, "Creación de servicio"),
        // --- LOLBins ---
        S("lolbin.certutil", @"certutil(?:\.exe)?\s+[^\r\n]*-urlcache[^\r\n]*\s-f\b|certutil(?:\.exe)?\s+[^\r\n]*-decode\b", 25, "certutil usado para descargar/decodificar"),
        S("lolbin.bitsadmin", @"bitsadmin(?:\.exe)?\s+/transfer", 15, "bitsadmin usado para descargar"),
        S("lolbin.mshta", @"mshta(?:\.exe)?\s+[""']?(?:https?:|javascript:|vbscript:)", 35, "mshta ejecutando contenido remoto/inline"),
        S("lolbin.regsvr32", @"regsvr32[^\r\n]*/i:\s*https?:[^\r\n]*scrobj", 40, "regsvr32 Squiblydoo"),
        S("lolbin.rundll32_js", @"rundll32[^\r\n]*javascript:", 40, "rundll32 ejecutando JavaScript"),
        // --- VBScript / JScript droppers ---
        S("vbs.shell_run", @"createobject\(\s*[""']wscript\.shell[""']\s*\)", 8, "Uso de WScript.Shell"),
        S("js.http", @"msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|microsoft\.xmlhttp", 12, "Petición HTTP desde script"),
        S("vbs.adodb_stream", @"adodb\.stream", 12, "Escritura binaria a disco desde script"),
        // --- Credenciales ---
        S("cred.mimikatz", @"sekurlsa::|lsadump::|invoke-mimikatz|kerberos::golden", 60, "Comandos de Mimikatz"),
        S("cred.lsass_dump", @"comsvcs(?:\.dll)?[^\r\n]*minidump|procdump[^\r\n]*lsass|out-minidump", 50, "Volcado de memoria de LSASS"),

        // --- Heurística PE (el patrón es el identificador de la comprobación en PeHeuristicEngine) ---
        P("pe.packer", 12, "Empaquetado con un compresor conocido (UPX, MPRESS, ASPack…): habitual también en software legítimo"),
        P("pe.protector", 18, "Protector u ofuscador (Themida, VMProtect, Enigma, ConfuserEx…): dificulta el análisis"),
        P("pe.packing_symptoms", 25, "Varios síntomas de empaquetado sin empaquetador identificado (cuentan como una sola evidencia)"),
        P("pe.bundler", 5, "Empaquetador de intérprete (PyInstaller, AutoIt): el código real va embebido"),
        P("pe.wx_section", 20, "Sección escribible y ejecutable"),
        P("pe.section_name_anomaly", 10, "Varias secciones sin nombre o con nombre no imprimible"),
        P("pe.ep_outside_sections", 35, "Punto de entrada fuera de las secciones"),
        P("pe.ep_in_headers", 30, "Punto de entrada dentro de las cabeceras"),
        P("pe.ep_not_executable", 25, "Punto de entrada en una sección sin permiso de ejecución"),
        P("pe.ep_in_last_section", 15, "Punto de entrada en la última sección"),
        P("pe.high_entropy_code", 20, "Código con entropía muy alta (cifrado/empaquetado)"),
        P("pe.virtual_only_exec", 20, "Sección ejecutable sin datos en disco (stub de desempaquetado)"),
        P("pe.size_mismatch", 10, "Sección ejecutable mucho mayor en memoria que en disco (desempaquetado en tiempo de ejecución)"),
        P("pe.tls_callbacks", 10, "Callbacks TLS junto a indicios de empaquetado (código antes del punto de entrada)"),
        P("pe.few_imports", 15, "Muy pocas importaciones (típico de empaquetado)"),
        P("pe.dynamic_api_resolution", 10, "Pocas importaciones y resolución dinámica de API"),
        P("pe.injection_apis", 30, "Combinación de API de inyección de código en otro proceso"),
        P("pe.process_hollowing", 35, "Combinación de API de vaciado de procesos (process hollowing)"),
        P("pe.keylogger_apis", 10, "API típicas de captura de teclado"),
        P("pe.anti_debug", 8, "Varias comprobaciones anti-depuración"),
        P("pe.anti_vm", 10, "Referencias a varias máquinas virtuales o sandboxes (evasión de análisis)"),
        P("pe.lsass_dump", 40, "Volcado de memoria de LSASS (robo de credenciales)"),
        P("pe.reflective_loader", 45, "Exporta ReflectiveLoader (carga reflexiva típica de Cobalt Strike/Metasploit)"),
        P("pe.overlay_high_entropy", 10, "Overlay grande con entropía alta y sin firma"),
        P("pe.embedded_pe_overlay", 15, "Ejecutable embebido en el overlay (dropper)"),
        P("pe.checksum_mismatch", 8, "Suma de comprobación PE incorrecta (binario modificado tras compilarse)"),
        P("pe.unsigned_driver", 25, "Controlador de kernel sin firma"),
        P("pe.double_extension", 40, "Doble extensión engañosa (documento.pdf.exe)"),
        P("pe.malformed", 10, "Cabeceras PE anómalas"),
    ];
}
