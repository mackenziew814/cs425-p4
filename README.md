# Project 4: Packet Parser

- Name: Mackenzie Wright
- Email: mackenziewright@u.boisestate.edu
- Class: CS425

## Known Bugs or Issues

No known issues.

##  Design

Every function that parses bytes takes a pointer and a length and never
reads past that length. The code in `src/lab.h` / `src/lab.c` is split into
three layers, each one built only on the layers below it.

Note: I put the capture in a file named `p4-captures`, so you must specify the folder to get a diff of the files using `./build/release/myapp p4-captures/malformed.pcap | diff - p4-captures/malformed.txt`.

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

**Display only.** The sort order and the "4 kB" rounding in the Conversations table are explained under Flows above, and the HTTP in snaplen.pcap's Protocol column is covered in the snaplen bullet. As stated above, none of these is a disagreement about the bytes.

### Questions

**Why do the first DHCP messages come from 0.0.0.0 and go to
255.255.255.255?** When the laptop sends frame 1 (DHCP Discover), it has no
IP address yet, so it uses 0.0.0.0. It also doesn't know where the DHCP
server is, so it sends to 255.255.255.255, the broadcast address that every
host on the local network receives. Frame 3 (DHCP Request) is still from
0.0.0.0, because the laptop can't use its new address until the server
confirms it in frame 4. The server's replies (frames 2 and 4) are also sent
to 255.255.255.255, because the laptop doesn't have an address yet to send
them to.

**The ARP request is 42 bytes and the reply is 60. Why?** Both frames hold
the same 42 bytes: a 14 byte Ethernet header and a 28 byte ARP message.
Ethernet frames must be at least 60 bytes, so shorter frames get padding
added. The capture was taken on the laptop:

- The request (frame 6) was sent by the laptop, and it was captured before
  the network card added the padding, so it shows 42 bytes.
- The reply (frame 7) was recieved by the laptop, and it arrived with the
  padding already added, so it shows 60 bytes.

**Which frame has a bad checksum, and what did TCP do about it?** Frame 15,
the server's first 1460 bytes of data, arrived with a bad checksum, so the
laptop threw it away.

- Frame 16, the next piece of data, arrived fine.
- Frame 17: the laptop sent a duplicate ACK (`ack=2215467234`, the same as
  frame 12). It means "I'm still missing the data starting here." The ACK
  also says the laptop already has frame 16.
- Frame 18: the server sent the missing 1460 bytes again. This time the
  checksum is ok.
- Frame 19: the laptop ACKed everything (`ack=2215469350`), covering both
  frame 18 and frame 16.

**What is frame 24, and what made the router send it?** Frame 24 is an
ICMP "Time Exceeded" message from the router 68.85.2.1. My parser prints it
as `proto=1`, because ICMP is IP protocol 1.

The router sent it because of frame 23, a traceroute probe that the laptop
sent with a TTL of 1. Each router lowers the TTL by 1. When the TTL reaches
0, the router throws the packet away and sends an error back to the sender.
So the first router dropped frame 23 and sent frame 24 back to the laptop.
That reply tells traceroute the address of the first router on the path.

## Experience

I used an AI first approach to complete this project. I used the Claude CLI to help me code this project, and I verified the data produced by this project by using WireShark. I've used WireShark before, so I knew how to use it and roughly where to look to verify the data. It was easier to verify the data because it's a relatively small data set compared to what you typically get on a capture which I appreciated. However, this was a good refresher for me because it's been a while since I've used WireShark or had to examine any data on it. A few things listed above that differed between the project's output and the WireShark listed data I thought were issues with the code, but after further investigation they were stating the same thing just in different orders. I enjoy working with these kinds of projects and learning more about how to utilize WireShark, so I enjoyed working on this project. 