rule PsExec_Service_Binary
{
    meta:
        description = "PsExec-family service binary (PSEXESVC/PAEXESVC) or its embedded service name"
        author = "blue-team"
        date = "2026-11-30"
        reference = "https://attack.mitre.org/techniques/T1569/002/"
    strings:
        $svc1 = "PSEXESVC" ascii wide nocase
        $svc2 = "PAEXESVC" ascii wide nocase
        $pipe = "\\PSEXESVC" ascii wide nocase
        $mz = { 4D 5A }
    condition:
        $mz at 0 and 2 of ($svc*)
}
