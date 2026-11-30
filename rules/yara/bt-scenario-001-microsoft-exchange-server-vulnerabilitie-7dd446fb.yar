rule Exchange_Webshell {
    strings:
        $s1 = "aspx"
        $s2 = "eval"
        $s3 = "Request"
    condition:
        $s1 and $s2 and $s3
}
