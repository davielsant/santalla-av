// Santalla AV - archivos de prueba (inofensivos).
rule Santalla_EICAR_Test_File
{
    meta:
        description = "Archivo de prueba antivirus EICAR (inofensivo)"
        author = "Santalla AV"
        threat_name = "EICAR-Test-File"
        severity = 100
        confidence = "1.0"
    strings:
        $eicar = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        $eicar at 0 and filesize < 256
}

rule Santalla_Lab_Simulated_Malware
{
    meta:
        description = "Marcador de muestra simulada del laboratorio Santalla (inofensiva)"
        author = "Santalla AV"
        threat_name = "Santalla.Lab.Simulated"
        severity = 100
        confidence = "1.0"
    strings:
        $m = { 53 41 4E 54 41 4C 4C 41 2D 4C 41 42 2D 53 49 4D 55 4C 41 54 45 44 2D 4D 41 4C 57 41 52 45 2D 37 66 33 63 39 61 }
    condition:
        $m
}
