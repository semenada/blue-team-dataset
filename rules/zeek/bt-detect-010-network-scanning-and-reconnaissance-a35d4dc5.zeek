global scan_tracker: table[addr] of set[port] &create_expire=10min;

event new_connection(c: connection)
    {
    if ( c$id$resp_p in scan_tracker[c$id$orig_h] )
        return;

    add scan_tracker[c$id$orig_h][c$id$resp_p];

    if ( |scan_tracker[c$id$orig_h]| == 50 )
        NOTICE([$note=Scan::Port_Scan,
                $msg=fmt("%s touched 50 distinct ports in 10 minutes", c$id$orig_h),
                $conn=c]);
    }
