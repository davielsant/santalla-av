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
    public const int Version = 7;
    private const string Scripts = ".ps1,.psm1,.psd1,.bat,.cmd,.vbs,.vbe,.js,.jse,.wsf,.wsh,.hta,.lnk,.sct,.py,.pyw";
    private const string Python = ".py,.pyw";
    private const string Notes = ".txt,.html,.htm,.hta,.rtf";

    private static BehaviorRule S(string id, string pattern, int weight, string description, string types = Scripts) =>
        new(id, "script", pattern, weight, description, types, true, "santalla", Version, ValidationState.Active);

    private static BehaviorRule P(string id, int weight, string description) =>
        new(id, "pe", id, weight, description, null, true, "santalla", Version, ValidationState.Active);

    public static IReadOnlyList<BehaviorRule> All { get; } =
    [
        // --- PowerShell / scripts ---
        S("ps.encoded_command", @"(?:^|[\s'""])[-/](?:e|ec|en|enc|enco|encod|encode|encodedcommand)\s+[A-Za-z0-9+/=]{40,}", 30, "PowerShell con comando codificado en Base64"),
        S("ps.download", @"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\s|net\.webclient|start-bitstransfer|invoke-restmethod", 8, "Descarga de contenido remoto"),
        S("ps.iex", @"\biex\b|invoke-expression", 8, "Ejecución dinámica de código (Invoke-Expression)"),
        S("ps.download_exec", @"(?:downloadstring|downloaddata)[\s\S]{0,200}(?:\biex\b|invoke-expression)|(?:\biex\b|invoke-expression)[\s\S]{0,120}(?:downloadstring|net\.webclient)", 35, "Descarga y ejecución en memoria (download cradle)"),
        S("ps.frombase64", @"frombase64string", 8, "Decodificación Base64 en script"),
        S("ps.reflection_load", @"reflection\.assembly\]::load(?:file)?\s*\(", 20, "Carga reflexiva de ensamblados"),
        S("ps.hidden_window", @"-w(?:indowstyle)?\s+h(?:idden)?\b", 8, "Ventana oculta"),
        S("ps.exec_bypass", @"-(?:exec(?:utionpolicy)?|ep)\s+bypass", 8, "Omisión de la política de ejecución"),
        S("obf.char_concat", @"(?:\[char\]\s*0?x?[0-9a-f]+\s*[\+,]\s*){8,}", 15, "Ofuscación por concatenación de caracteres"),
        S("obf.long_base64", @"[A-Za-z0-9+/]{2000,}={0,2}", 10, "Bloque Base64 muy largo embebido"),
        S("ps.add_type_winapi", @"add-type[\s\S]{0,600}(?:dllimport|virtualalloc|createthread|kernel32)", 20, "Declaración de API nativas de Windows desde PowerShell"),
        S("ps.shellcode_runner", @"virtualalloc[\s\S]{0,800}(?:createthread|getdelegateforfunctionpointer|marshal\]::copy)", 40, "Ejecución de código en memoria (VirtualAlloc + hilo/delegado)"),
        S("js.packer_eval", @"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)", 20, "JavaScript empaquetado con eval (p,a,c,k,e,d)"),
        S("js.activex_exec", @"new\s+activexobject\s*\(\s*[""']wscript\.shell[""']\s*\)[\s\S]{0,400}\.(?:run|exec)\s*\(", 20, "JScript que ejecuta comandos con WScript.Shell"),
        S("vbs.execute_obf", @"\bexecute(?:global)?\s*\(?\s*(?:chrw?\s*\(|strreverse\s*\(|replace\s*\()", 25, "VBScript que ejecuta código construido dinámicamente"),
        S("vbs.download_exec", @"(?:xmlhttp|winhttp)[\s\S]{0,1200}adodb\.stream[\s\S]{0,1200}(?:\.run\b|shell\.application|\.exec\b)", 35, "Script que descarga, guarda y ejecuta un archivo"),
        S("bat.substring_obf", @"(?:%[a-z0-9_]+:~-?\d+,-?\d+%[^\r\n]{0,10}){12,}", 20, "Batch ofuscado con subcadenas de variables"),
        S("py.exec_decoded", @"\bexec\s*\(\s*(?:base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex|__import__\(\s*['""]base64)", 35, "Python que ejecuta código decodificado", Python),
        S("py.download_exec", @"(?:urllib\.request\.urlopen|urlretrieve|requests\.get)[\s\S]{0,500}(?:\bexec\s*\(|subprocess\.(?:popen|call|run)|os\.system|os\.startfile)", 20, "Python que descarga y ejecuta", Python),
        S("hta.active_content", @"<hta:application[\s\S]{0,4000}(?:activexobject|createobject)", 15, "Aplicación HTA con objetos ActiveX", ".hta"),
        // --- Manipulación de seguridad ---
        S("sec.defender_tamper", @"set-mppreference[^\r\n]*-disable(?:realtimemonitoring|behaviormonitoring|ioavprotection|scriptscanning|intrusionpreventionsystem)\s+(?:\$true|1)|add-mppreference[^\r\n]*-exclusion(?:path|process|extension)", 40, "Intento de desactivar o excluir Microsoft Defender"),
        S("sec.amsi_bypass", @"amsiutils|amsiinitfailed|amsiscanbuffer|amsicontext", 45, "Evasión de AMSI"),
        S("sec.eventlog_clear", @"wevtutil(?:\.exe)?\s+cl\b|clear-eventlog", 25, "Borrado de registros de eventos"),
        S("sec.firewall_off", @"netsh\s+(?:adv)?firewall\s+set\s+[^\r\n]*state\s+off", 25, "Desactivación del cortafuegos"),
        S("sec.uac_bypass", @"\\ms-settings\\shell\\open\\command|fodhelper(?:\.exe)?[\s\S]{0,200}delegateexecute|eventvwr(?:\.exe)?[\s\S]{0,200}mscfile", 40, "Técnica conocida de bypass de UAC"),
        S("sec.defender_service", @"(?:sc(?:\.exe)?\s+(?:stop|config|delete)\s+windefend|(?:stop|set)-service\s+[^\r\n]*windefend)", 35, "Intento de detener o deshabilitar el servicio de Microsoft Defender"),
        S("persist.ifeo", @"image file execution options\\[^\r\n]*(?:debugger|globalflag)", 35, "Secuestro mediante Image File Execution Options"),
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
        S("bat.download_run", @"(?:certutil(?:\.exe)?\s+[^\r\n]*-urlcache|bitsadmin(?:\.exe)?\s+/transfer|curl(?:\.exe)?\s+[^\r\n]*\s-o\s)[^\r\n]*%(?:temp|tmp|appdata|localappdata|public|programdata)%[\s\S]{0,300}?\b(?:start|call)\b[^\r\n]{0,20}%(?:temp|tmp|appdata|localappdata|public|programdata)%", 35, "Descarga a una carpeta temporal y ejecución del archivo descargado"),
        S("lolbin.mshta", @"mshta(?:\.exe)?\s+[""']?(?:https?:|javascript:|vbscript:)", 35, "mshta ejecutando contenido remoto/inline"),
        S("lolbin.regsvr32", @"regsvr32[^\r\n]*/i:\s*https?:[^\r\n]*scrobj", 40, "regsvr32 Squiblydoo"),
        S("lolbin.rundll32_js", @"rundll32[^\r\n]*javascript:", 40, "rundll32 ejecutando JavaScript"),
        // --- VBScript / JScript droppers ---
        S("vbs.shell_run", @"createobject\(\s*[""']wscript\.shell[""']\s*\)", 8, "Uso de WScript.Shell"),
        S("js.http", @"msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|microsoft\.xmlhttp", 12, "Petición HTTP desde script"),
        S("vbs.adodb_stream", @"adodb\.stream", 12, "Escritura binaria a disco desde script"),
        S("ransom.mass_encrypt", @"(?:get-childitem|\bgci\b|\bdir\b|walk\()[^\r\n]*(?:-recurse|\bos\.walk)[\s\S]{0,1200}(?:aesmanaged|aes\]::create|rijndael|createencryptor|fernet|aes\.new)[\s\S]{0,1200}(?:remove-item|\.delete\(|writeallbytes|set-content|os\.remove)", 40, "Recorrido recursivo + cifrado + borrado (patrón de ransomware)"),
        // --- Credenciales ---
        S("cred.mimikatz", @"sekurlsa::|lsadump::|invoke-mimikatz|kerberos::golden", 60, "Comandos de Mimikatz"),
        S("cred.sam_dump", @"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)\b", 40, "Copia de las colmenas SAM/SECURITY/SYSTEM"),
        S("cred.browser_data", @"(?:login data|\bcookies\b)[\s\S]{0,400}(?:local state|encrypted_key|cryptunprotectdata)", 35, "Lectura de contraseñas o cookies de navegadores"),
        S("cred.wifi_keys", @"netsh\s+wlan\s+show\s+profile[^\r\n]*key\s*=\s*clear", 20, "Extracción de claves Wi-Fi"),
        S("exfil.upload_file", @"invoke-(?:webrequest|restmethod)[^\r\n]*-method\s+post[^\r\n]*-infile|\.uploadfile\s*\(", 15, "Envío de archivos a un servidor remoto"),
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
        P("pe.capabilities", 30, "Varias capacidades peligrosas deducidas de las importaciones (cuentan como una sola evidencia)"),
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
