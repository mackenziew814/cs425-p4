# Project 4: Packet Parser

- Name: TODO
- Email: TODO
- Class: TODO

## Known Bugs or Issues

No known issues.

##  Design

Every function that parses bytes takes a pointer and a length and never
reads past that length. The code in `src/lab.h` / `src/lab.c` is split into
three layers, each one built only on the layers below it.

### Layer 1: the pcap reader

`pcap_open(reader, buf, len)` checks the 24 byte file header of a capture
that is already in memory, and `pcap_next(reader, record)` hands out one
record at a time. The reader never touches a file, so a test can give it any
bytes it likes, including a header cut off after 7 bytes.

- The magic number decides the byte order. It is read as little endian and
  as big endian, and the one that gives `0xa1b2c3d4` wins. Every header
  field after that is built a byte at a time with shifts in that order:
  no struct casts, no `ntohs`.
- Before it hands out a record, `pcap_next` checks that the 16 byte record
  header fits, that `caplen <= origlen`, and that `caplen` bytes are left in
  the file. All of these comparisons are done against the bytes remaining,
  so a huge `caplen` such as `0xffffffff` can't overflow an offset.
- Errors are a `pcap_status` enum, and `pcap_strerror` turns one into a
  message. A pcapng file gets its own message.

### Layer 2: header parsers, checksum, formatting

- `parse_eth`, `parse_arp`, `parse_ipv4`, `parse_tcp` and `parse_udp` each
  take `(pointer, length)` and fill in a struct. Each returns `HDR_OK`,
  `HDR_SHORT` (the header does not fit in the bytes given) or `HDR_ILLEGAL`
  (it fits, but a field is not legal, such as an IHL under 5).
- `csum_add`, `csum_fold`, `inet_checksum` and `transport_cksum_ok`
  implement the Internet checksum (RFC 1071) and the TCP/UDP pseudo header.
- `format_ipv4`, `format_mac` and `format_tcp_flags` write into a buffer
  whose size the caller passes.

This layer does no I/O and no allocation.

### Layer 3: decoding and reporting

- `decode_frame` walks one frame down the stack (Ethernet, then ARP or
  IPv4, then TCP or UDP) using the layer 2 parsers, in the order the
  assignment specifies, and stops at the first problem. It also handles the
  details:
  - It clamps to the IPv4 total length, so Ethernet padding is never
    treated as payload.
  - It starts the transport header at IHL x 4.
  - It reports `partial` when the snaplen cut off part of the segment.
- `flow_table_add`, `flow_table_print` and `flow_table_free` keep a
  growable array of flows in the order they were first seen. A frame
  matches a flow in either direction.
- `process_capture` runs a whole capture and writes the report to a
  `FILE *`, which lets the tests point it at a `tmpfile()` and read back
  what it wrote.

`main.c` only parses the command line with `getopt`, reads the file into
memory, and calls `process_capture`.

## Wireshark

### Flows (Statistics → Conversations)

| Flow | My packets | My bytes | Wireshark packets | Wireshark bytes |
|---|---|---|---|---|
| UDP 0.0.0.0:68 <> 255.255.255.255:67 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.1:67 <> 255.255.255.255:68 | 2 | 684 | 2 | 684 |
| UDP 68.85.2.101:51334 <> 68.87.71.226:53 | 2 | 164 | 2 | 164 |
| TCP 68.85.2.101:49152 <> 64.233.169.105:80 | 13 | 4403 | 13 | 4403 (shown as "4 kB") |
| UDP 68.85.2.101:41337 <> 64.233.169.105:33434 | 1 | 82 | 1 | 82 |

All five flows match. Two things looked like disagreements at first but are
only how Wireshark displays the table:

- **Order.** Wireshark sorts by Address A by default, so the traceroute
  flow (41337) is listed above the DNS flow (51334). Its Stream ID column
  (0, 1, 2, 3) gives the first-seen order, which is the order my summary
  uses.
- **Rounding.** Wireshark shows the TCP flow's bytes as "4 kB". Its
  direction columns give the exact total. A → B (the laptop's frames 10,
  12, 13, 17, 19, 20, 22) is 479 bytes, the same as Wireshark shows. B → A
  (the server's frames 11, 14, 15, 16, 18, 21) is
  66+60+1514+710+1514+60 = 3924. The total is 479 + 3924 = 4403.

Wireshark's per-direction counts agree too. The DNS flow is 1 packet and 74
bytes A → B (frame 8), and 1 packet and 90 bytes B → A (frame 9). The DHCP
and traceroute flows have traffic in one direction only.

### Checksums, sequence numbers, snaplen

- **Checksum validation:** With "Validate the TCP checksum if possible"
  turned on, Wireshark flags exactly one frame, frame 15, with a TCP
  checksum error. That is the same frame my parser prints with `cksum=bad`.
  No UDP frame is flagged. Wireshark labels the frames that follow it:
  frame 16 is "Continuation" (more of the HTTP response), frame 17 is
  `[TCP Dup ACK 12#1]`, and frame 18 is `[TCP Retransmission]`.
- **Raw sequence numbers:** With relative sequence numbers turned off,
  Wireshark's Seq and Ack match my output exactly. For example, frame 17 is
  `Seq=3127851098 Ack=2215467234` and frame 18 is
  `Seq=2215467234 Ack=3127851098`, both the same as my lines.
- **snaplen.pcap, frame 15:** Wireshark puts HTTP in the Protocol column,
  because the 42 payload bytes that survived the cut begin with
  `HTTP/1.1 200 OK`. The TCP checksum status is **Unverified**: Wireshark
  can't check a checksum over 1460 payload bytes when only 42 were
  captured. My parser agrees. It prints `cksum=partial`, because only 96 of
  the 1514 bytes were captured, but still reports `len=1460`, taken from the
  IPv4 and TCP headers.

### Disagreements

**TCP window.** On frame 17 my parser prints `win=502`, where Wireshark's
Info column shows `Win=64256`. On frame 18 mine prints `win=1050` and
Wireshark shows `Win=268800`. This is not a parser bug: the two programs
show different quantities. The SYNs negotiate window scaling:

- frame 10, the laptop's SYN, has the option `wscale 7`, so ×128;
- frame 11, the server's SYN-ACK, has `wscale 8`, so ×256.

Wireshark shows the *calculated* window, which is the raw field shifted by
the scale: 502 × 128 = 64256 and 1050 × 256 = 268800. The assignment asks
for the raw 16 bit field, unscaled, and that is what the header holds.
Wireshark shows the same raw value as "Window: 502" in the TCP details,
just above "Calculated window size: 64256". I left the parser as it is.

**Display only.** The Conversations table is sorted by address, not by
first appearance, and it rounds 4403 bytes to "4 kB" (see above). The
Protocol column says HTTP for frame 15 of snaplen.pcap, where my parser
stops at TCP. None of these is a disagreement about the bytes.

### Questions

**Why do the first DHCP messages come from 0.0.0.0 and go to
255.255.255.255?** In frame 1 (DHCP Discover) the laptop has no IP address
yet and doesn't know where the DHCP server is. It uses 0.0.0.0 as its source
("this host, no address") and sends to the limited broadcast address
255.255.255.255, inside an Ethernet broadcast to `ff:ff:ff:ff:ff:ff`, so
every host on the subnet, the DHCP server included, receives it. Frame 3
(DHCP Request) is still from 0.0.0.0, because the laptop can't use the
offered 68.85.2.101 until the server confirms it in frame 4 (DHCP ACK). The
server in frames 2 and 4 also sends to 255.255.255.255, because the laptop
can't yet receive unicast traffic for an address it hasn't taken.

**The ARP request is 42 bytes and the reply is 60. Why?** Both carry
the same 14 byte Ethernet header and 28 byte ARP message, which makes 42
bytes. Ethernet's minimum frame is 64 bytes, or 60 without the 4 byte FCS.
The capture was taken on the laptop:

- Frame 6 (the request) is a frame the laptop *sent*. It was captured
  before the network card padded it, so the capture shows 42 bytes.
- Frame 7 (the reply) is a frame the laptop *received*. It arrived already
  padded to 60 bytes.

The 18 padding bytes are not part of the ARP message, and that is why the
parser never trusts the frame length for payload sizes. Frames 14 and 21
show the same thing for TCP: a 54 byte segment was padded to 60.

**Which frame has a bad checksum, and what did TCP do about it?**

1. Frame 15 is the server's first 1460 byte data segment
   (`seq=2215467234`), and it has `cksum=bad`. The laptop's TCP discards it.
2. Frame 16 (`seq=2215468694`, 656 bytes) arrives intact but out of order,
   because it follows the bytes the laptop discarded.
3. Frame 17: the laptop answers with a duplicate ACK,
   `ack=2215467234`, the same value it sent in frame 12, meaning it is still
   waiting for that byte. Wireshark labels it `[TCP Dup ACK 12#1]`. It also
   carries a SACK block, `SLE=2215468694 SRE=2215469350`, which tells the
   server the laptop already holds frame 16's bytes. SACK was agreed in the
   handshake (frame 11 carries the SACK-permitted option), so only the
   missing 1460 bytes need resending.
4. A single duplicate ACK is not enough for fast retransmit, which needs 3.
   So the server waits for its retransmission timer to run out and resends
   the segment about 230 ms later, in frame 18 (same `seq=2215467234`,
   `len=1460`, `cksum=ok`), which Wireshark labels `[TCP Retransmission]`.
5. Frame 19: the laptop then ACKs `2215469350` = 2215467234 + 1460 + 656.
   That one cumulative ACK covers both the retransmitted segment and frame
   16, which the laptop had buffered.

**What is frame 24, and what made the router send it?** Frame 24 is an
ICMP Time Exceeded message (type 11, code 0, "TTL exceeded in transit") from
the gateway router 68.85.2.1. My parser prints it as `proto=1`. Frame 23 is a
traceroute probe: a UDP datagram to 64.233.169.105:33434 with TTL 1. The
first router decremented the TTL to 0, discarded the datagram, and sent this
ICMP error back to the laptop. The error carries the original IPv4 header and
the first 8 bytes of the UDP header, which is how traceroute matches the
reply to its probe and learns the address of the first hop. Frame 23's IPv4
header also has options (IHL 7, a 28 byte header), so its UDP header starts
at byte 28 of the datagram, not 20.

## Experience

TODO: Describe your experience with the project (struggles, breakthroughs,
etc.).
