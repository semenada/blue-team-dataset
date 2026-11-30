rule SUNBURST {
    strings:
        $s1 = "SolarWinds.Orion.Core.BusinessLayer"
        $s2 = "avsvmcloud.com"
    condition:
        $s1 or $s2
}
