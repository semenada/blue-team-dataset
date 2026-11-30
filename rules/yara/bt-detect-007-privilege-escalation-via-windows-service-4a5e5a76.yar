rule Unquoted_Service_Path_Config
{
    meta:
        description = "Registry export or config blob describing a service with an unquoted path containing spaces"
        author = "blue-team"
        date = "2026-11-30"
    strings:
        $k1 = "SYSTEM\\CurrentControlSet\\Services\\" ascii wide nocase
        $v1 = "ImagePath" ascii wide
        $p1 = /ImagePath.{0,40}[A-Za-z]:\\[^"\x00]{0,80}\s[^"\x00]{0,80}\.exe/ nocase wide
    condition:
        $k1 and $v1 and $p1
}
