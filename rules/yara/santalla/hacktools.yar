// Santalla AV - herramientas de robo de credenciales.
rule Santalla_HackTool_Mimikatz
{
    meta:
        description = "Cadenas caracteristicas de Mimikatz"
        author = "Santalla AV"
        threat_name = "HackTool.Mimikatz"
        severity = 90
        confidence = "0.9"
    strings:
        $s1 = "\x73\x65\x6b\x75\x72\x6c\x73\x61\x3a\x3a\x6c\x6f\x67\x6f\x6e\x70\x61\x73\x73\x77\x6f\x72\x64\x73" ascii wide nocase
        $s2 = "\x67\x65\x6e\x74\x69\x6c\x6b\x69\x77\x69" ascii wide nocase
        $s3 = "\x6c\x73\x61\x64\x75\x6d\x70\x3a\x3a\x73\x61\x6d" ascii wide nocase
        $s4 = "\x6b\x65\x72\x62\x65\x72\x6f\x73\x3a\x3a\x67\x6f\x6c\x64\x65\x6e" ascii wide nocase
    condition:
        3 of them
}
