rule Credential_Dumping_Tool_Markers
{
    meta:
        description = "Strings and imports typical of Mimikatz and its derivatives"
        author = "blue-team"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1003/001/"
    strings:
        $s1 = "sekurlsa::logonpasswords" ascii wide nocase
        $s2 = "privilege::debug" ascii wide nocase
        $s3 = "lsadump::sam" ascii wide nocase
        $s4 = "kerberos::golden" ascii wide nocase
        $s5 = "dpapi::masterkey" ascii wide nocase
        $s6 = "mimidrv" ascii wide nocase
        $s7 = "ERROR kuhl_m_sekurlsa" ascii wide
    condition:
        2 of them
}
