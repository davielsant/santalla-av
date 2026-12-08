// Santalla AV - scripts y accesos directos maliciosos.
rule Santalla_LNK_PowerShell_Hidden
{
    meta:
        description = "Acceso directo (.lnk) que lanza PowerShell oculto o codificado"
        author = "Santalla AV"
        threat_name = "Trojan.LNK.PowerShellLauncher"
        severity = 70
        confidence = "0.85"
    strings:
        $ps = "\x70\x6f\x77\x65\x72\x73\x68\x65\x6c\x6c" wide nocase
        $o1 = "\x2d\x65\x6e\x63" wide nocase
        $o2 = "\x68\x69\x64\x64\x65\x6e" wide nocase
        $o3 = "\x64\x6f\x77\x6e\x6c\x6f\x61\x64\x73\x74\x72\x69\x6e\x67" wide nocase
        $o4 = "\x66\x72\x6f\x6d\x62\x61\x73\x65\x36\x34\x73\x74\x72\x69\x6e\x67" wide nocase
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and $ps and 1 of ($o*)
}

rule Santalla_PHP_Webshell_Eval
{
    meta:
        description = "Webshell PHP: eval de datos codificados recibidos por HTTP"
        author = "Santalla AV"
        threat_name = "Backdoor.PHP.Webshell"
        severity = 80
        confidence = "0.85"
    strings:
        $php = "\x3c\x3f\x70\x68\x70" nocase
        $e1 = /ev[a]l\s*\(\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $e2 = /(assert|ev[a]l)\s*\(\s*\$_(POST|GET|REQUEST)\s*\[/ nocase
    condition:
        $php and 1 of ($e*) and filesize < 1MB
}

rule Santalla_PS_Download_Execute
{
    meta:
        description = "Script PowerShell que descarga y ejecuta en memoria"
        author = "Santalla AV"
        threat_name = "Trojan.PowerShell.Downloader"
        category = "heuristic"
        severity = 55
        confidence = "0.8"
    strings:
        $d1 = "\x64\x6f\x77\x6e\x6c\x6f\x61\x64\x73\x74\x72\x69\x6e\x67\x28" nocase
        $d2 = "\x64\x6f\x77\x6e\x6c\x6f\x61\x64\x64\x61\x74\x61\x28" nocase
        $x1 = "\x69\x65\x78" nocase
        $x2 = "\x69\x6e\x76\x6f\x6b\x65\x2d\x65\x78\x70\x72\x65\x73\x73\x69\x6f\x6e" nocase
        $w = "\x6e\x65\x74\x2e\x77\x65\x62\x63\x6c\x69\x65\x6e\x74" nocase
    condition:
        filesize < 2MB and 1 of ($d*) and 1 of ($x*) and $w
}
