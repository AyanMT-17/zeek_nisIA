module ZeekMonitoringLab;

export {
    redef enum Notice::Type += {
        Port_Scan_Detected,
        Rejected_Connection_Burst,
        Large_Transfer_Detected,
        Long_Lived_Connection
    };

    const port_scan_threshold = 15 &redef;
    const port_scan_window = 5min &redef;
    const rejected_connection_threshold = 10 &redef;
    const rejected_connection_window = 5min &redef;
    const large_transfer_threshold = 50 * 1024 * 1024 &redef;
    const long_connection_threshold = 30min &redef;
}

global scanned_ports: table[addr] of set[port] &write_expire=port_scan_window;
global rejected_connections: table[addr] of count &default=0 &write_expire=rejected_connection_window;

event Conn::log_conn(rec: Conn::Info)
{
    local src = rec$id$orig_h;
    local dst = rec$id$resp_h;

    if ( src !in scanned_ports )
        scanned_ports[src] = set();

    add scanned_ports[src][rec$id$resp_p];

    if ( |scanned_ports[src]| == port_scan_threshold )
        NOTICE([$note=Port_Scan_Detected,
                $src=src,
                $dst=dst,
                $msg=fmt("%s contacted %d unique destination ports within %s",
                         src, |scanned_ports[src]|, port_scan_window)]);

    if ( rec?$conn_state && rec$conn_state == "REJ" )
    {
        rejected_connections[src] += 1;

        if ( rejected_connections[src] == rejected_connection_threshold )
            NOTICE([$note=Rejected_Connection_Burst,
                    $src=src,
                    $dst=dst,
                    $msg=fmt("%s triggered %d rejected connections within %s",
                             src, rejected_connections[src], rejected_connection_window)]);
    }

    local total_bytes: count = 0;

    if ( rec?$orig_ip_bytes )
        total_bytes += rec$orig_ip_bytes;

    if ( rec?$resp_ip_bytes )
        total_bytes += rec$resp_ip_bytes;

    if ( total_bytes >= large_transfer_threshold )
        NOTICE([$note=Large_Transfer_Detected,
                $src=src,
                $dst=dst,
                $msg=fmt("Large transfer observed between %s and %s: %d bytes",
                         src, dst, total_bytes)]);

    if ( rec?$duration && rec$duration >= long_connection_threshold )
        NOTICE([$note=Long_Lived_Connection,
                $src=src,
                $dst=dst,
                $msg=fmt("Long-lived connection observed between %s and %s lasting %s",
                         src, dst, rec$duration)]);
}
