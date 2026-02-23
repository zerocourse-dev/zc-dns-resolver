# frozen_string_literal: true

require "spec_helper"

RSpec.describe DnsResolver do
  let(:resolver) { DnsResolver.new }

  # ── encode_name ──

  describe "#encode_name" do
    it "encodes a simple domain" do
      encoded = resolver.encode_name("example.com")
      expect(encoded).to eq("\x07example\x03com\x00".b)
    end

    it "encodes a subdomain" do
      encoded = resolver.encode_name("www.example.com")
      expect(encoded).to eq("\x03www\x07example\x03com\x00".b)
    end

    it "encodes a single label" do
      encoded = resolver.encode_name("localhost")
      expect(encoded).to eq("\x09localhost\x00".b)
    end

    it "strips trailing dot" do
      encoded = resolver.encode_name("example.com.")
      expect(encoded).to eq("\x07example\x03com\x00".b)
    end
  end

  # ── decode_name ──

  describe "#decode_name" do
    it "decodes a simple encoded name" do
      packet = "\x07example\x03com\x00".b
      name, offset = resolver.decode_name(packet, 0)
      expect(name).to eq("example.com")
      expect(offset).to eq(13) # 1+7 + 1+3 + 1 = 13
    end

    it "decodes a name with compression pointer" do
      # Packet: first name at offset 0, pointer at offset 13
      packet = "\x07example\x03com\x00".b       # offset 0-12: example.com (13 bytes)
      packet += "\x03www\xC0\x00".b               # offset 13-18: www + pointer to 0
      name, offset = resolver.decode_name(packet, 13)
      expect(name).to eq("www.example.com")
      expect(offset).to eq(19) # 1+3 + 2 (pointer) = 6 bytes from 13
    end

    it "handles nested compression pointers" do
      packet = "\x03com\x00".b             # offset 0-4: com (5 bytes)
      packet += "\x07example\xC0\x00".b    # offset 5-14: example -> com (10 bytes)
      packet += "\x03www\xC0\x05".b         # offset 15-20: www -> example.com
      name, _offset = resolver.decode_name(packet, 15)
      expect(name).to eq("www.example.com")
    end
  end

  # ── build_query ──

  describe "#build_query" do
    it "builds a valid DNS query packet" do
      query = resolver.build_query("example.com", DnsResolver::TYPE_A, id: 0x1234)
      expect(query).to be_a(String)
      expect(query.encoding).to eq(Encoding::ASCII_8BIT)

      # Header: 12 bytes
      id, flags, qdcount = query[0..5].unpack("nnn")
      expect(id).to eq(0x1234)
      expect(flags & 0x8000).to eq(0) # QR=0 (query)
      expect(qdcount).to eq(1)
    end

    it "includes the encoded question" do
      query = resolver.build_query("test.com", DnsResolver::TYPE_A, id: 1)
      # After 12-byte header, should contain encoded name + type + class
      question_section = query[12..]
      # Should start with encoded "test.com"
      expect(question_section).to start_with("\x04test\x03com\x00".b)
    end

    it "sets correct record type in question" do
      query = resolver.build_query("example.com", DnsResolver::TYPE_AAAA, id: 1)
      # Name ends with \x00, then 2 bytes type, 2 bytes class
      name_end = query.index("\x00".b, 12) # first \x00 after header
      type_bytes = query[name_end + 1, 2]
      expect(type_bytes.unpack1("n")).to eq(DnsResolver::TYPE_AAAA)
    end
  end

  # ── parse_header ──

  describe "#parse_header" do
    it "parses a 12-byte header" do
      # Build a header: ID=0x1234, flags=0x8180 (response, recursion), qd=1, an=2, ns=0, ar=0
      raw = [0x1234, 0x8180, 1, 2, 0, 0].pack("nnnnnn")
      raw += "\x00" * 20 # pad to look like a packet
      header = resolver.parse_header(raw)
      expect(header.id).to eq(0x1234)
      expect(header.flags).to eq(0x8180)
      expect(header.qdcount).to eq(1)
      expect(header.ancount).to eq(2)
      expect(header.nscount).to eq(0)
      expect(header.arcount).to eq(0)
    end

    it "extracts all six fields" do
      raw = [100, 256, 1, 3, 2, 1].pack("nnnnnn")
      raw += "\x00" * 20
      header = resolver.parse_header(raw)
      expect(header.id).to eq(100)
      expect(header.ancount).to eq(3)
      expect(header.nscount).to eq(2)
      expect(header.arcount).to eq(1)
    end
  end

  # ── parse_record ──

  describe "#parse_record" do
    it "parses an A record" do
      # Build a minimal packet with a record
      # Name: example.com (inline)
      name = "\x07example\x03com\x00".b
      # Type=A(1), Class=IN(1), TTL=300, RDLENGTH=4, RDATA=93.184.216.34
      rdata = [93, 184, 216, 34].pack("CCCC")
      record_bytes = name + [1, 1, 300, 4].pack("nnNn") + rdata
      packet = "\x00" * 12 + record_bytes  # 12-byte header prefix

      rec, new_offset = resolver.parse_record(packet, 12)
      expect(rec.name).to eq("example.com")
      expect(rec.type).to eq(DnsResolver::TYPE_A)
      expect(rec.klass).to eq(DnsResolver::CLASS_IN)
      expect(rec.ttl).to eq(300)
      expect(rec.data).to eq("93.184.216.34")
    end

    it "parses a CNAME record" do
      name = "\x03www\x07example\x03com\x00".b
      # CNAME target: example.com (encoded inline in rdata)
      target = "\x07example\x03com\x00".b
      record_bytes = name + [5, 1, 3600, target.length].pack("nnNn") + target
      packet = "\x00" * 12 + record_bytes

      rec, _offset = resolver.parse_record(packet, 12)
      expect(rec.type).to eq(DnsResolver::TYPE_CNAME)
      expect(rec.data).to eq("example.com")
    end

    it "parses an AAAA record" do
      name = "\x07example\x03com\x00".b
      # IPv6: 2606:2800:220:1:248:1893:25c8:1946
      rdata = [0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946].pack("n8")
      record_bytes = name + [28, 1, 600, 16].pack("nnNn") + rdata
      packet = "\x00" * 12 + record_bytes

      rec, _offset = resolver.parse_record(packet, 12)
      expect(rec.type).to eq(DnsResolver::TYPE_AAAA)
      expect(rec.data).to include("2606")
    end
  end

  # ── parse_response ──

  describe "#parse_response" do
    it "parses a response with one answer" do
      # Build a complete response: header + question + answer
      header = [0x1234, 0x8180, 1, 1, 0, 0].pack("nnnnnn")
      question_name = "\x07example\x03com\x00".b
      question = question_name + [1, 1].pack("nn") # TYPE_A, CLASS_IN

      answer_name = "\xC0\x0C".b  # pointer to offset 12 (question name)
      answer_rdata = [93, 184, 216, 34].pack("CCCC")
      answer = answer_name + [1, 1, 300, 4].pack("nnNn") + answer_rdata

      packet = header + question + answer

      result = resolver.parse_response(packet)
      expect(result[:header].id).to eq(0x1234)
      expect(result[:answers].length).to eq(1)
      expect(result[:answers][0].type).to eq(DnsResolver::TYPE_A)
      expect(result[:answers][0].data).to eq("93.184.216.34")
    end

    it "parses a response with multiple answers" do
      header = [0xABCD, 0x8180, 1, 2, 0, 0].pack("nnnnnn")
      question_name = "\x04test\x03com\x00".b
      question = question_name + [1, 1].pack("nn")

      answer1_name = "\xC0\x0C".b
      answer1_rdata = [1, 2, 3, 4].pack("CCCC")
      answer1 = answer1_name + [1, 1, 60, 4].pack("nnNn") + answer1_rdata

      answer2_name = "\xC0\x0C".b
      answer2_rdata = [5, 6, 7, 8].pack("CCCC")
      answer2 = answer2_name + [1, 1, 60, 4].pack("nnNn") + answer2_rdata

      packet = header + question + answer1 + answer2

      result = resolver.parse_response(packet)
      expect(result[:answers].length).to eq(2)
      expect(result[:answers][0].data).to eq("1.2.3.4")
      expect(result[:answers][1].data).to eq("5.6.7.8")
    end

    it "parses authority and additional sections" do
      header = [1, 0x8180, 1, 0, 1, 1].pack("nnnnnn")
      question_name = "\x07example\x03com\x00".b
      question = question_name + [1, 1].pack("nn")

      # Authority: NS record
      ns_name = "\xC0\x0C".b
      ns_target = "\x02ns\x07example\x03com\x00".b
      authority = ns_name + [2, 1, 3600, ns_target.length].pack("nnNn") + ns_target

      # Additional: A record for the NS
      a_name = "\x02ns\x07example\x03com\x00".b
      a_rdata = [10, 0, 0, 1].pack("CCCC")
      additional = a_name + [1, 1, 3600, 4].pack("nnNn") + a_rdata

      packet = header + question + authority + additional

      result = resolver.parse_response(packet)
      expect(result[:authorities].length).to eq(1)
      expect(result[:authorities][0].type).to eq(DnsResolver::TYPE_NS)
      expect(result[:additionals].length).to eq(1)
      expect(result[:additionals][0].type).to eq(DnsResolver::TYPE_A)
    end
  end

  # ── type_name ──

  describe "#type_name" do
    it "returns A for type 1" do
      expect(resolver.type_name(DnsResolver::TYPE_A)).to eq("A")
    end

    it "returns CNAME for type 5" do
      expect(resolver.type_name(DnsResolver::TYPE_CNAME)).to eq("CNAME")
    end

    it "returns AAAA for type 28" do
      expect(resolver.type_name(DnsResolver::TYPE_AAAA)).to eq("AAAA")
    end

    it "returns MX for type 15" do
      expect(resolver.type_name(DnsResolver::TYPE_MX)).to eq("MX")
    end

    it "returns NS for type 2" do
      expect(resolver.type_name(DnsResolver::TYPE_NS)).to eq("NS")
    end
  end

  # ── format_result ──

  describe "#format_result" do
    it "formats A records" do
      records = [
        DnsResolver::Record.new(name: "example.com", type: DnsResolver::TYPE_A,
                                klass: 1, ttl: 300, data: "93.184.216.34")
      ]
      result = resolver.format_result("example.com", records)
      expect(result).to include("example.com")
      expect(result).to include("93.184.216.34")
      expect(result).to include("A")
    end

    it "formats multiple records" do
      records = [
        DnsResolver::Record.new(name: "test.com", type: DnsResolver::TYPE_A,
                                klass: 1, ttl: 60, data: "1.2.3.4"),
        DnsResolver::Record.new(name: "test.com", type: DnsResolver::TYPE_A,
                                klass: 1, ttl: 60, data: "5.6.7.8")
      ]
      result = resolver.format_result("test.com", records)
      expect(result).to include("1.2.3.4")
      expect(result).to include("5.6.7.8")
    end

    it "handles empty records" do
      result = resolver.format_result("nope.com", [])
      expect(result).to include("nope.com")
    end
  end

  # ── round-trip: build_query → parse_response ──

  describe "round-trip" do
    it "build_query produces parseable packet header" do
      query = resolver.build_query("example.com", DnsResolver::TYPE_A, id: 42)
      header = resolver.parse_header(query)
      expect(header.id).to eq(42)
      expect(header.qdcount).to eq(1)
    end
  end
end
