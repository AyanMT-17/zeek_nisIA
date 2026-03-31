module ZeekMonitoringLab;

export {
    redef enum Notice::Type += {
        Suspicious_DNS_Query,
        NXDOMAIN_Burst
    };

    const suspicious_dns_query_length = 60 &redef;
    const nxdomain_threshold = 8 &redef;
    const nxdomain_window = 5min &redef;
}

global nxdomain_counts: table[addr] of count &default=0 &write_expire=nxdomain_window;

event DNS::log_dns(rec: DNS::Info)
{
    local src = rec$id$orig_h;

    if ( rec?$query )
    {
        if ( |rec$query| >= suspicious_dns_query_length )
            NOTICE([$note=Suspicious_DNS_Query,
                    $src=src,
                    $msg=fmt("Long DNS query observed from %s: %s", src, rec$query)]);

        if ( /^[A-Za-z0-9+\/_-]{30,}\./ in rec$query )
            NOTICE([$note=Suspicious_DNS_Query,
                    $src=src,
                    $msg=fmt("Encoded-looking DNS label observed from %s: %s", src, rec$query)]);
    }

    if ( rec?$rcode_name && rec$rcode_name == "NXDOMAIN" )
    {
        nxdomain_counts[src] += 1;

        if ( nxdomain_counts[src] == nxdomain_threshold )
            NOTICE([$note=NXDOMAIN_Burst,
                    $src=src,
                    $msg=fmt("%s generated %d NXDOMAIN responses within %s",
                             src, nxdomain_counts[src], nxdomain_window)]);
    }
}
