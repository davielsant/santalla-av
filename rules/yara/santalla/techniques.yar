// Santalla AV - tecnicas y familias (cadenas en hexadecimal; validadas contra el banco de archivos legitimos).

rule Santalla_CobaltStrike_Beacon_Config
{
    meta:
        description = "Configuracion de Cobalt Strike Beacon (claro o XOR 0x69/0x2e), tambien en memoria"
        author = "Santalla AV"
        threat_name = "Backdoor.CobaltStrike.Beacon"
        severity = 85
        confidence = "0.9"
    strings:
        // Tres primeros ajustes: BeaconType (short), Port (short), SleepTime (int). En claro solo aparece en memoria
        // o en volcados; en disco suele ir cifrado con XOR 0x69 (v3) o 0x2e (v4).
        $plain = { 00 01 00 01 00 02 ?? ?? 00 02 00 01 00 02 ?? ?? 00 03 00 02 00 04 }
        $x69 = { 69 68 69 68 69 6B ?? ?? 69 6B 69 68 69 6B ?? ?? 69 6A 69 6B 69 6D }
        $x2e = { 2E 2F 2E 2F 2E 2C ?? ?? 2E 2C 2E 2F 2E 2C ?? ?? 2E 2D 2E 2C 2E 2A }
    condition:
        any of them
}

rule Santalla_Metasploit_BlockApi_Shellcode
{
    meta:
        description = "Shellcode con resolucion de API por hash ror13 (block_api de Metasploit y derivados)"
        author = "Santalla AV"
        threat_name = "Exploit.Shellcode.BlockApi"
        severity = 80
        confidence = "0.85"
    strings:
        $h1 = { 68 4C 77 26 07 }
        $h2 = { 68 29 80 6B 00 }
        $h3 = { 68 EA 0F DF E0 }
        $h4 = { 68 99 A5 74 61 }
        $h5 = { 68 58 A4 53 E5 }
        $h6 = { 68 02 D9 C8 5F }
        $x1 = { 41 BA 4C 77 26 07 }
        $x2 = { 41 BA 29 80 6B 00 }
        $x3 = { 41 BA EA 0F DF E0 }
        $x4 = { 41 BA 99 A5 74 61 }
        $x5 = { 41 BA 58 A4 53 E5 }
        $x6 = { 41 BA 02 D9 C8 5F }
    condition:
        3 of ($h*) or 3 of ($x*)
}

rule Santalla_Ransomware_Recovery_Inhibit_PE
{
    meta:
        description = "Ejecutable con varios comandos para impedir la recuperacion del sistema (instantaneas, arranque, copias)"
        author = "Santalla AV"
        threat_name = "Ransom.Generic.RecoveryInhibit"
        severity = 75
        confidence = "0.85"
    strings:
        $r1 = "\x76\x73\x73\x61\x64\x6d\x69\x6e\x20\x64\x65\x6c\x65\x74\x65\x20\x73\x68\x61\x64\x6f\x77\x73" ascii wide nocase
        $r2 = "\x73\x68\x61\x64\x6f\x77\x63\x6f\x70\x79\x20\x64\x65\x6c\x65\x74\x65" ascii wide nocase
        $r3 = "\x72\x65\x63\x6f\x76\x65\x72\x79\x65\x6e\x61\x62\x6c\x65\x64\x20\x6e\x6f" ascii wide nocase
        $r4 = "\x77\x62\x61\x64\x6d\x69\x6e\x20\x64\x65\x6c\x65\x74\x65\x20\x63\x61\x74\x61\x6c\x6f\x67" ascii wide nocase
        $r5 = "\x62\x6f\x6f\x74\x73\x74\x61\x74\x75\x73\x70\x6f\x6c\x69\x63\x79\x20\x69\x67\x6e\x6f\x72\x65\x61\x6c\x6c\x66\x61\x69\x6c\x75\x72\x65\x73" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Santalla_InfoStealer_Browsers_And_Wallets
{
    meta:
        description = "Ejecutable que referencia credenciales de navegadores y varios monederos de criptomonedas"
        author = "Santalla AV"
        threat_name = "Trojan.InfoStealer.Generic"
        severity = 75
        confidence = "0.8"
    strings:
        $b1 = "\x5c\x47\x6f\x6f\x67\x6c\x65\x5c\x43\x68\x72\x6f\x6d\x65\x5c\x55\x73\x65\x72\x20\x44\x61\x74\x61" ascii wide nocase
        $b2 = "\x5c\x4d\x6f\x7a\x69\x6c\x6c\x61\x5c\x46\x69\x72\x65\x66\x6f\x78\x5c\x50\x72\x6f\x66\x69\x6c\x65\x73" ascii wide nocase
        $b3 = "\x4c\x6f\x67\x69\x6e\x20\x44\x61\x74\x61" ascii wide nocase
        $b4 = "\x65\x6e\x63\x72\x79\x70\x74\x65\x64\x5f\x6b\x65\x79" ascii wide nocase
        $w1 = "\x5c\x45\x78\x6f\x64\x75\x73\x5c" ascii wide nocase
        $w2 = "\x5c\x45\x6c\x65\x63\x74\x72\x75\x6d\x5c\x77\x61\x6c\x6c\x65\x74\x73" ascii wide nocase
        $w3 = "\x5c\x45\x74\x68\x65\x72\x65\x75\x6d\x5c\x6b\x65\x79\x73\x74\x6f\x72\x65" ascii wide nocase
        $w4 = "\x5c\x54\x65\x6c\x65\x67\x72\x61\x6d\x20\x44\x65\x73\x6b\x74\x6f\x70\x5c\x74\x64\x61\x74\x61" ascii wide nocase
        $w5 = "\x5c\x61\x74\x6f\x6d\x69\x63\x5c\x4c\x6f\x63\x61\x6c\x20\x53\x74\x6f\x72\x61\x67\x65" ascii wide nocase
        $w6 = "\x77\x61\x6c\x6c\x65\x74\x2e\x64\x61\x74" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of ($b*) and 3 of ($w*)
}

rule Santalla_ASPX_Webshell
{
    meta:
        description = "Webshell ASP.NET: ejecuta comandos recibidos por HTTP"
        author = "Santalla AV"
        threat_name = "Backdoor.ASPX.Webshell"
        severity = 70
        confidence = "0.8"
    strings:
        $page = "\x3c\x25\x40\x20\x50\x61\x67\x65" nocase
        $in1 = "\x52\x65\x71\x75\x65\x73\x74\x2e\x46\x6f\x72\x6d" nocase
        $in2 = "\x52\x65\x71\x75\x65\x73\x74\x2e\x51\x75\x65\x72\x79\x53\x74\x72\x69\x6e\x67" nocase
        $in3 = "\x52\x65\x71\x75\x65\x73\x74\x2e\x50\x61\x72\x61\x6d\x73" nocase
        $ex1 = "\x50\x72\x6f\x63\x65\x73\x73\x53\x74\x61\x72\x74\x49\x6e\x66\x6f" nocase
        $ex2 = "\x50\x72\x6f\x63\x65\x73\x73\x2e\x53\x74\x61\x72\x74" nocase
        $ex3 = "\x63\x6d\x64\x2e\x65\x78\x65" nocase
    condition:
        filesize < 500KB and $page and 1 of ($in*) and 1 of ($ex*)
}

rule Santalla_PowerShell_Reverse_Shell
{
    meta:
        description = "Shell inversa en PowerShell: lee ordenes de un socket TCP y las ejecuta"
        author = "Santalla AV"
        threat_name = "Backdoor.PowerShell.ReverseShell"
        severity = 70
        confidence = "0.85"
    strings:
        $tcp = "\x4e\x65\x74\x2e\x53\x6f\x63\x6b\x65\x74\x73\x2e\x54\x43\x50\x43\x6c\x69\x65\x6e\x74" nocase
        $stream = "\x47\x65\x74\x53\x74\x72\x65\x61\x6d\x28\x29" nocase
        $x1 = "\x69\x65\x78" nocase
        $x2 = "\x49\x6e\x76\x6f\x6b\x65\x2d\x45\x78\x70\x72\x65\x73\x73\x69\x6f\x6e" nocase
        $read = "\x2e\x52\x65\x61\x64\x28" nocase
    condition:
        filesize < 1MB and $tcp and $stream and $read and 1 of ($x*)
}
