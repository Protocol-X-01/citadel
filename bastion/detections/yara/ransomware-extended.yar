/*
 * Additional ransomware hunt rules.
 *
 * Purpose: detect encrypted-file artifacts, ransom notes in additional
 * languages, and pre-positioning markers. Match text/file names — not malware
 * samples. Tune to your environment.
 */

rule Ransom_Note_Multilingual
{
    meta:
        description = "Ransom-note phrasing in additional languages"
        author = "BASTION"
        date = "2026-12-19"
        mitre = "T1486"

    strings:
        $a1 = "seus arquivos foram criptografados" nocase
        $a2 = "tus archivos han sido cifrados" nocase
        $a3 = "vos fichiers ont ete cryptes" nocase
        $a4 = "Ihre Dateien wurden verschlusselt" nocase
        $a5 = "i tuoi file sono stati criptati" nocase
        $a6 = "vaše soubory byly sifrovany" nocase

    condition:
        1 of ($a*) and filesize < 500KB
}

rule Ransom_File_Extension_Patterns
{
    meta:
        description = "Known ransomware-encrypted file extensions (file listings only)"
        author = "BASTION"
        date = "2026-12-19"
        mitre = "T1486"

    strings:
        $n1 = ".locked" nocase
        $n2 = ".encrypted" nocase
        $n3 = ".enc" nocase
        $n4 = ".crypt" nocase
        $n5 = ".darkside" nocase
        $n6 = ".lockbit" nocase
        $n7 = ".akira" nocase
        $n8 = ".royal" nocase
        $n9 = ".blackcat" nocase
        $n10 = ".alphv" nocase

    condition:
        any of ($n*)
}
