rule Exchange_Webshell_Generic
{
    meta:
        description = "Server-side script under the Exchange web root with request-controlled execution"
        author = "blue-team"
        date = "2026-11-30"
    strings:
        $a1 = "Request[" ascii nocase
        $a2 = "Request.Form" ascii nocase
        $a3 = "Request.QueryString" ascii nocase
        $b1 = "ProcessStartInfo" ascii
        $b2 = "Assembly.Load" ascii
        $b3 = "eval(" ascii nocase
        $b4 = "Execute(" ascii nocase
    condition:
        filesize < 200KB and 1 of ($a*) and 1 of ($b*)
}
