# frozen_string_literal: true

# DNS Resolver — Build and parse DNS packets, resolve domain names
#
# Implement in order:
#   1. encode_name / decode_name — DNS name encoding (labels)
#   2. build_query — construct a DNS query packet
#   3. parse_header — parse the 12-byte DNS header
#   4. parse_record — parse a single resource record
#   5. parse_response — parse a complete DNS response
#   6. send_query — send UDP query to a nameserver
#   7. resolve — recursive resolution from root servers
#
# DNS packet format (RFC 1035):
#   Header (12 bytes) + Question + Answer + Authority + Additional

class DnsResolver
  # Standard DNS record types
  TYPE_A     = 1
  TYPE_NS    = 2
  TYPE_CNAME = 5
  TYPE_MX    = 15
  TYPE_AAAA  = 28

  # DNS classes
  CLASS_IN = 1

  # Root nameserver IP (a.root-servers.net)
  ROOT_SERVER = "198.41.0.4"

  # A DNS header (12 bytes).
  # @return [Hash] with keys :id, :flags, :qdcount, :ancount, :nscount, :arcount
  Header = Struct.new(:id, :flags, :qdcount, :ancount, :nscount, :arcount, keyword_init: true)

  # A DNS resource record.
  Record = Struct.new(:name, :type, :klass, :ttl, :data, keyword_init: true)

  # Encode a domain name into DNS wire format (label encoding).
  # "example.com" → "\x07example\x03com\x00"
  #
  # @param name [String] domain name like "example.com"
  # @return [String] binary encoded name
  def encode_name(name)
    raise NotImplementedError, "Implement encode_name"
  end

  # Decode a DNS-encoded name from a packet at the given offset.
  # Handles both labels and compression pointers (0xC0).
  #
  # @param packet [String] the full DNS packet (binary)
  # @param offset [Integer] byte offset to start reading
  # @return [Array(String, Integer)] [decoded_name, new_offset]
  def decode_name(packet, offset)
    raise NotImplementedError, "Implement decode_name"
  end

  # Build a DNS query packet for a given domain and record type.
  #
  # @param domain [String] domain to query (e.g. "example.com")
  # @param type [Integer] record type (TYPE_A, TYPE_AAAA, etc.)
  # @param id [Integer] query ID (default: random)
  # @return [String] binary DNS query packet
  def build_query(domain, type = TYPE_A, id: rand(65536))
    raise NotImplementedError, "Implement build_query"
  end

  # Parse the 12-byte DNS header from a packet.
  #
  # @param packet [String] binary DNS packet
  # @return [Header] parsed header struct
  def parse_header(packet)
    raise NotImplementedError, "Implement parse_header"
  end

  # Parse a single resource record from the packet at the given offset.
  #
  # @param packet [String] the full DNS packet
  # @param offset [Integer] byte offset of the record
  # @return [Array(Record, Integer)] [parsed_record, new_offset]
  def parse_record(packet, offset)
    raise NotImplementedError, "Implement parse_record"
  end

  # Parse a complete DNS response packet.
  #
  # @param packet [String] binary DNS response
  # @return [Hash] { header: Header, questions: [...], answers: [Record],
  #   authorities: [Record], additionals: [Record] }
  def parse_response(packet)
    raise NotImplementedError, "Implement parse_response"
  end

  # Send a DNS query over UDP to a nameserver and return the raw response.
  #
  # @param query [String] binary query packet
  # @param server [String] nameserver IP address
  # @param port [Integer] DNS port (default 53)
  # @param timeout [Numeric] seconds to wait (default 2)
  # @return [String] raw binary response, or nil on timeout
  def send_query(query, server, port: 53, timeout: 2)
    raise NotImplementedError, "Implement send_query"
  end

  # Resolve a domain name to IP address(es) by querying DNS servers
  # starting from the root. Follows NS referrals and CNAME chains.
  #
  # @param domain [String] domain to resolve
  # @param type [Integer] record type (default TYPE_A)
  # @param server [String] starting nameserver (default ROOT_SERVER)
  # @return [Array<String>] resolved IP addresses or record data
  def resolve(domain, type = TYPE_A, server: ROOT_SERVER)
    raise NotImplementedError, "Implement resolve"
  end

  # Convert a record type integer to its string name.
  #
  # @param type [Integer] e.g. 1, 5, 28
  # @return [String] e.g. "A", "CNAME", "AAAA"
  def type_name(type)
    raise NotImplementedError, "Implement type_name"
  end

  # Format a resolved result as a human-readable string.
  #
  # @param domain [String] queried domain
  # @param records [Array<Record>] answer records
  # @return [String] formatted output
  def format_result(domain, records)
    raise NotImplementedError, "Implement format_result"
  end
end
