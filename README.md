# DNS Resolver

A ZeroCourse project for Course 7.1: Network Fundamentals and Application Layer.

## What You'll Build

A DNS resolver in Ruby that builds and parses raw DNS packets (RFC 1035), sends UDP queries, and follows the referral chain from root servers through TLD and authoritative servers to resolve domain names.

### Methods

| Method | Description |
|--------|-------------|
| `encode_name(name)` | Encode "example.com" to DNS wire format (labels + null) |
| `decode_name(packet, offset)` | Decode a name from a packet, handling compression pointers |
| `build_query(domain, type, id:)` | Build a DNS query packet (header + question) |
| `parse_header(packet)` | Parse the 12-byte DNS header |
| `parse_record(packet, offset)` | Parse one resource record from the packet |
| `parse_response(packet)` | Parse a complete response (header + all sections) |
| `send_query(query, server, port:, timeout:)` | Send UDP query to a nameserver |
| `resolve(domain, type, server:)` | Full recursive resolution from root servers |
| `type_name(type)` | Convert record type integer to string ("A", "AAAA", etc.) |
| `format_result(domain, records)` | Format results as human-readable string |

## Getting Started

1. Install dependencies:
   ```bash
   bundle install
   ```

2. Run the tests (they will all fail initially):
   ```bash
   bundle exec rspec
   ```

3. Open `lib/dns_resolver.rb` and implement each method.

## Tips

- Start with `encode_name`: split on ".", prepend each label's length as a byte, end with `\x00`.
- `decode_name` must handle compression pointers: if a byte has the top 2 bits set (0xC0), the next byte is an offset into the packet. Follow the pointer but don't advance your read position past the 2-byte pointer.
- `build_query`: pack the 12-byte header with `[id, flags, 1, 0, 0, 0].pack("nnnnnn")`, then append the encoded question name + type + class.
- For `parse_record`, A records have 4-byte RDATA → join as dotted decimal. AAAA has 16 bytes → format as IPv6 hex groups. CNAME/NS have an encoded name in RDATA.
- `send_query` uses `UDPSocket`: `socket.send(query, 0, server, port)` then `socket.recvfrom(4096)`.
- `resolve` is recursive: send query to server, if answers found return them. If NS records in authority section, find their IPs in additionals and recurse with the new server.

## DNS Packet Format

```
+--+--+--+--+--+--+--+--+--+--+--+--+
|           Header (12 bytes)         |
+--+--+--+--+--+--+--+--+--+--+--+--+
|      Question Section               |
+--+--+--+--+--+--+--+--+--+--+--+--+
|      Answer Section                  |
+--+--+--+--+--+--+--+--+--+--+--+--+
|      Authority Section               |
+--+--+--+--+--+--+--+--+--+--+--+--+
|      Additional Section              |
+--+--+--+--+--+--+--+--+--+--+--+--+
```

## Running Tests

```bash
bundle exec rspec                        # Run all tests
bundle exec rspec --format doc           # Verbose output
bundle exec rspec spec/ -e "encode"      # Run specific tests
```
