# Zeek vs Wireshark

Zeek and Wireshark are complementary tools, but they serve different operational needs.

## Zeek

- Focuses on security monitoring and network telemetry
- Produces structured logs instead of showing every packet by default
- Makes it easier to scale investigations across long captures
- Supports custom detection policies and alert generation
- Is well suited for SOC workflows, baselining, and incident response

## Wireshark

- Focuses on packet-by-packet inspection
- Preserves low-level protocol detail for troubleshooting
- Is ideal when you need to inspect retransmissions, malformed packets, or protocol edge cases
- Is best for deep packet analysis rather than long-term behavioral monitoring

## Practical Rule of Thumb

Use Zeek when you want to understand who talked to whom, over which protocol, for how long, with what outcome, and whether the behavior looks suspicious.

Use Wireshark when you need to inspect the exact packet sequence and payload details behind a specific connection or failure.
