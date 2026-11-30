rule Ransomware_Recovery_Inhibition_Strings
{
    meta:
        description = "Common ransomware recovery-inhibition and note strings"
        author = "blue-team"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1490/"
    strings:
        $vss1 = "vssadmin delete shadows" ascii wide nocase
        $vss2 = "wbadmin delete catalog" ascii wide nocase
        $vss3 = "bcdedit /set" ascii wide nocase
        $note1 = "your files have been encrypted" ascii wide nocase
        $note2 = "readme_decrypt" ascii wide nocase
        $note3 = "how_to_decrypt" ascii wide nocase
        $ext1 = ".encrypted" ascii wide nocase
        $ext2 = ".locked" ascii wide nocase
    condition:
        any of ($vss*) or 2 of ($note*) or 1 of ($ext1, $ext2)
}
