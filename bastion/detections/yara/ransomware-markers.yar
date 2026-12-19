/*
 * Ransomware marker hunt rules.
 *
 * Purpose: find ransom notes, renamed-file patterns, and staging artifacts in
 * file shares / logs AFTER an incident is suspected, and baseline-hunt for
 * pre-positioning. These match *text artifacts*, not malware samples.
 * Tune strings to your environment; expect false positives in security blogs
 * and training material stored on the same shares.
 */

rule Ransom_Note_Generic_Markers
{
    meta:
        description = "Generic ransom-note phrasing in text/output files"
        author = "BASTION"
        date = "2026-12-19"
        mitre = "T1486"

    strings:
        $a1 = "your files have been encrypted" nocase
        $a2 = "your files are encrypted" nocase
        $a3 = "to recover your files" nocase
        $a4 = "decrypt.id" nocase
        $a5 = "pay in bitcoin" nocase
        $a6 = "do not delete this file" nocase

    condition:
        2 of ($a*) and filesize < 500KB
}

rule Ransom_Note_Filename_Patterns
{
    meta:
        description = "Common ransom-note / renamed-file name patterns (apply to file listings, not content)"
        author = "BASTION"
        date = "2026-12-19"

    strings:
        $n1 = "RECOVER_FILES" nocase
        $n2 = "DECRYPT_INSTRUCTIONS" nocase
        $n3 = "YOUR_FILES_ARE_ENCRYPTED" nocase
        $n4 = "HOW_TO_RECOVER" nocase
        $n5 = "README_TO_DECRYPT" nocase

    condition:
        any of ($n*)
}
