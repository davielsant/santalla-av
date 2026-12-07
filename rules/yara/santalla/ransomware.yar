// Santalla AV - comportamiento ransomware embebido en ejecutables.
rule Santalla_Ransomware_Recovery_Inhibit
{
    meta:
        description = "Ejecutable con ordenes para destruir copias de recuperacion (vssadmin/wbadmin/bcdedit)"
        author = "Santalla AV"
        threat_name = "Ransom.Generic.RecoveryInhibit"
        severity = 75
        confidence = "0.85"
    strings:
        $vss = "\x76\x73\x73\x61\x64\x6d\x69\x6e\x20\x64\x65\x6c\x65\x74\x65\x20\x73\x68\x61\x64\x6f\x77\x73" ascii wide nocase
        $vssx = "\x76\x73\x73\x61\x64\x6d\x69\x6e\x2e\x65\x78\x65\x20\x64\x65\x6c\x65\x74\x65\x20\x73\x68\x61\x64\x6f\x77\x73" ascii wide nocase
        $wb = "\x77\x62\x61\x64\x6d\x69\x6e\x20\x64\x65\x6c\x65\x74\x65\x20\x63\x61\x74\x61\x6c\x6f\x67" ascii wide nocase
        $bcd = "\x72\x65\x63\x6f\x76\x65\x72\x79\x65\x6e\x61\x62\x6c\x65\x64\x20\x6e\x6f" ascii wide nocase
        $wmi = "\x73\x68\x61\x64\x6f\x77\x63\x6f\x70\x79\x20\x64\x65\x6c\x65\x74\x65" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Santalla_Ransom_Note_In_Binary
{
    meta:
        description = "Ejecutable que contiene texto tipico de nota de rescate"
        author = "Santalla AV"
        threat_name = "Ransom.Generic.Note"
        severity = 70
        confidence = "0.8"
    strings:
        $n1 = "\x79\x6f\x75\x72\x20\x66\x69\x6c\x65\x73\x20\x68\x61\x76\x65\x20\x62\x65\x65\x6e\x20\x65\x6e\x63\x72\x79\x70\x74\x65\x64" ascii wide nocase
        $n2 = "\x61\x6c\x6c\x20\x79\x6f\x75\x72\x20\x66\x69\x6c\x65\x73\x20\x61\x72\x65\x20\x65\x6e\x63\x72\x79\x70\x74\x65\x64" ascii wide nocase
        $p1 = "\x62\x69\x74\x63\x6f\x69\x6e" ascii wide nocase
        $p2 = "\x2e\x6f\x6e\x69\x6f\x6e" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and 1 of ($n*) and 1 of ($p*)
}
