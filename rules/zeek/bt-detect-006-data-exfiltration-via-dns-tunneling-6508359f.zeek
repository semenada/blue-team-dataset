event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
    {
    if ( |query| >= 52 && /[A-Za-z0-9+\/=]{30,}/ in query )
        NOTICE([$note=DNS::Tunnel_Suspect,
                $msg=fmt("Long or encoded DNS query (%d bytes): %s", |query|, query),
                $sub=query, $conn=c]);
    }
