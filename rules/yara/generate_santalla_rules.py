"""Genera las reglas YARA propias de Santalla AV.

Las cadenas se escriben escapadas (hexadecimal o \\xNN) para que los propios archivos .yar no
contengan los literales que detectan: así ni YARA ni otros antivirus marcan el archivo de reglas.

Uso: python -I generate_santalla_rules.py <directorio_salida>
"""
import os
import sys

out = sys.argv[1]


def hx(s, wide=False):
    """Cadena hexadecimal YARA (sensible a mayúsculas)."""
    b = s.encode('utf-16-le') if wide else s.encode('ascii')
    return '{ ' + ' '.join(f'{c:02X}' for c in b) + ' }'


def esc(s):
    """Cadena de texto YARA con cada carácter escapado: admite nocase/wide y no contiene el literal."""
    return '"' + ''.join('\\x%02x' % ord(c) for c in s) + '"'


def rv(s):
    """Los literales se guardan invertidos en este fuente."""
    return s[::-1]


def pair(name, s):
    return f'        ${name} = {esc(s)} ascii wide nocase\n'


eicar = rv('*H+H$!ELIF-TSET-SURIVITNA-DRADNATS-RACIE$}7)CC7)^P(45XZP\\4[PA@%P!O5X')

files = {}
files['test_files.yar'] = f'''// Santalla AV - archivos de prueba (inofensivos).
rule Santalla_EICAR_Test_File
{{
    meta:
        description = "Archivo de prueba antivirus EICAR (inofensivo)"
        author = "Santalla AV"
        threat_name = "EICAR-Test-File"
        severity = 100
        confidence = "1.0"
    strings:
        $eicar = {hx(eicar)}
    condition:
        $eicar at 0 and filesize < 256
}}

rule Santalla_Lab_Simulated_Malware
{{
    meta:
        description = "Marcador de muestra simulada del laboratorio Santalla (inofensiva)"
        author = "Santalla AV"
        threat_name = "Santalla.Lab.Simulated"
        severity = 100
        confidence = "1.0"
    strings:
        $m = {hx(rv('a9c3f7-ERAWLAM-DETALUMIS-BAL-ALLATNAS'))}
    condition:
        $m
}}
'''

files['ransomware.yar'] = f'''// Santalla AV - comportamiento ransomware embebido en ejecutables.
rule Santalla_Ransomware_Recovery_Inhibit
{{
    meta:
        description = "Ejecutable con ordenes para destruir copias de recuperacion (vssadmin/wbadmin/bcdedit)"
        author = "Santalla AV"
        threat_name = "Ransom.Generic.RecoveryInhibit"
        severity = 75
        confidence = "0.85"
    strings:
{pair('vss', rv('swodahs eteled nimdassv'))}{pair('vssx', rv('swodahs eteled exe.nimdassv'))}{pair('wb', rv('golatac eteled nimdabw'))}{pair('bcd', rv('on delbaneyrevocer'))}{pair('wmi', rv('eteled ypocwodahs'))}    condition:
        uint16(0) == 0x5A4D and 2 of them
}}

rule Santalla_Ransom_Note_In_Binary
{{
    meta:
        description = "Ejecutable que contiene texto tipico de nota de rescate"
        author = "Santalla AV"
        threat_name = "Ransom.Generic.Note"
        severity = 70
        confidence = "0.8"
    strings:
{pair('n1', rv('detpyrcne neeb evah selif ruoy'))}{pair('n2', rv('detpyrcne era selif ruoy lla'))}{pair('p1', rv('nioctib'))}{pair('p2', rv('noino.'))}    condition:
        uint16(0) == 0x5A4D and 1 of ($n*) and 1 of ($p*)
}}
'''

files['hacktools.yar'] = f'''// Santalla AV - herramientas de robo de credenciales.
rule Santalla_HackTool_Mimikatz
{{
    meta:
        description = "Cadenas caracteristicas de Mimikatz"
        author = "Santalla AV"
        threat_name = "HackTool.Mimikatz"
        severity = 90
        confidence = "0.9"
    strings:
{pair('s1', rv('sdrowssapnogol::aslrukes'))}{pair('s2', rv('iwiklitneg'))}{pair('s3', rv('mas::pmudasl'))}{pair('s4', rv('nedlog::sorebrek'))}    condition:
        3 of them
}}
'''

files['scripts.yar'] = f'''// Santalla AV - scripts y accesos directos maliciosos.
rule Santalla_LNK_PowerShell_Hidden
{{
    meta:
        description = "Acceso directo (.lnk) que lanza PowerShell oculto o codificado"
        author = "Santalla AV"
        threat_name = "Trojan.LNK.PowerShellLauncher"
        severity = 70
        confidence = "0.85"
    strings:
        $ps = {esc(rv('llehsrewop'))} wide nocase
        $o1 = {esc(rv('cne-'))} wide nocase
        $o2 = {esc(rv('neddih'))} wide nocase
        $o3 = {esc(rv('gnirtsdaolnwod'))} wide nocase
        $o4 = {esc(rv('gnirts46esabmorf'))} wide nocase
    condition:
        uint32(0) == 0x0000004C and uint32(4) == 0x00021401 and $ps and 1 of ($o*)
}}

rule Santalla_PHP_Webshell_Eval
{{
    meta:
        description = "Webshell PHP: eval de datos codificados recibidos por HTTP"
        author = "Santalla AV"
        threat_name = "Backdoor.PHP.Webshell"
        severity = 80
        confidence = "0.85"
    strings:
        $php = {esc(rv('php?<'))} nocase
        $e1 = /ev[a]l\\s*\\(\\s*(base64_decode|gzinflate|str_rot13|gzuncompress)\\s*\\(\\s*\\$_(POST|GET|REQUEST|COOKIE)/ nocase
        $e2 = /(assert|ev[a]l)\\s*\\(\\s*\\$_(POST|GET|REQUEST)\\s*\\[/ nocase
    condition:
        $php and 1 of ($e*) and filesize < 1MB
}}

rule Santalla_PS_Download_Execute
{{
    meta:
        description = "Script PowerShell que descarga y ejecuta en memoria"
        author = "Santalla AV"
        threat_name = "Trojan.PowerShell.Downloader"
        severity = 55
        confidence = "0.8"
    strings:
        $d1 = {esc(rv('(gnirtsdaolnwod'))} nocase
        $d2 = {esc(rv('(ataddaolnwod'))} nocase
        $x1 = {esc(rv('xei'))} nocase
        $x2 = {esc(rv('noisserpxe-ekovni'))} nocase
        $w = {esc(rv('tneilcbew.ten'))} nocase
    condition:
        filesize < 2MB and 1 of ($d*) and 1 of ($x*) and $w
}}
'''

os.makedirs(out, exist_ok=True)
for name, text in files.items():
    with open(os.path.join(out, name), 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
print('ok', len(files))
