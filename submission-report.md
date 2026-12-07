# Submission Report

- Submission generated at 12/07/2026 at 04:08:33

- Machine info: Linux runnervm5g69j 7.0.0-1020-azure #21-Ubuntu SMP PREEMPT Tue Oct 27 22:34:38 UTC 2026 x86_64 GNU/Linux

## Note to Students

Please read this report carefully before submission.
Ensure that all sections are complete and accurate.
Look for any errors in the build or test outputs.
If you find any issues, correct them before submitting.
Post any questions on the class discussion board for help.


---

## README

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
---


## Build Output

This section was generated by running `make all` in the project root directory.

```bash
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug/main.c.o
mkdir -p build/debug
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug/lab.c.o
cc -g -O0 -DDEBUG -fno-omit-frame-pointer -fsanitize=address build/debug/main.c.o build/debug/lab.c.o -o build/debug/myapp_d -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/main.c -o build/release/main.c.o
mkdir -p build/release
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion -c src/lab.c -o build/release/lab.c.o
cc -Wall -Wextra -O2 -fPIE -MMD -MP -Wformat -Wformat=2 -Wconversion -Wsign-conversion -Wimplicit-fallthrough -fstack-protector-strong -Werror=format-security -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion build/release/main.c.o build/release/lab.c.o -o build/release/myapp 
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/main.c -o build/tests/main.c.o
mkdir -p build/tests
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c src/lab.c -o build/tests/lab.c.o
mkdir -p build/tests/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/lab-test.c -o build/tests/lab-test.c.o
mkdir -p build/tests/harness/
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage -c tests/harness/unity.c -o build/tests/harness/unity.c.o
cc -g -O0 -DTEST -fprofile-arcs -ftest-coverage build/tests/main.c.o build/tests/lab.c.o build/tests/lab-test.c.o build/tests/harness/unity.c.o -o build/tests/myapp_t -fprofile-arcs -ftest-coverage
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
make[1]: Entering directory '/home/runner/work/cs425-p4/cs425-p4'
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/main.c -o build/debug-test/main.c.o
mkdir -p build/debug-test
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c src/lab.c -o build/debug-test/lab.c.o
mkdir -p build/debug-test/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/lab-test.c -o build/debug-test/lab-test.c.o
mkdir -p build/debug-test/harness/
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address -c tests/harness/unity.c -o build/debug-test/harness/unity.c.o
cc -g -O0 -DDEBUG -DTEST -fno-omit-frame-pointer -fsanitize=address build/debug-test/main.c.o build/debug-test/lab.c.o build/debug-test/lab-test.c.o build/debug-test/harness/unity.c.o -o build/debug-test/myapp_td -fsanitize=address
make[1]: Leaving directory '/home/runner/work/cs425-p4/cs425-p4'
Builds completed. You can run the application with: ./build/release/myapp
You can run the debug build with: ./build/debug/myapp_d
You can run the test build with: ./build/tests/myapp_t
You can run the debug-test build with: ./build/debug-test/myapp_td
```

---

## Coverage Report

This section was generated by running `make report` in the project root directory.

```bash
tests/lab-test.c:1090:test_byte_readers:PASS
tests/lab-test.c:1092:test_pcap_little_endian:PASS
tests/lab-test.c:1093:test_pcap_big_endian:PASS
tests/lab-test.c:1094:test_pcap_empty_capture:PASS
tests/lab-test.c:1095:test_pcap_cut_in_file_header:PASS
tests/lab-test.c:1096:test_pcap_pcapng:PASS
tests/lab-test.c:1097:test_pcap_bad_magic_version_linktype:PASS
tests/lab-test.c:1098:test_pcap_cut_in_record_header:PASS
tests/lab-test.c:1099:test_pcap_cut_in_record_data:PASS
tests/lab-test.c:1100:test_pcap_caplen_more_than_origlen:PASS
tests/lab-test.c:1101:test_pcap_huge_caplen_does_not_overflow:PASS
tests/lab-test.c:1102:test_pcap_strerror:PASS
tests/lab-test.c:1104:test_parse_eth:PASS
tests/lab-test.c:1105:test_parse_arp:PASS
tests/lab-test.c:1106:test_parse_ipv4:PASS
tests/lab-test.c:1107:test_parse_ipv4_with_options:PASS
tests/lab-test.c:1108:test_parse_tcp:PASS
tests/lab-test.c:1109:test_parse_udp:PASS
tests/lab-test.c:1111:test_checksum_rfc1071_example:PASS
tests/lab-test.c:1112:test_checksum_odd_length:PASS
tests/lab-test.c:1113:test_checksum_multiple_carries:PASS
tests/lab-test.c:1114:test_transport_cksum_ok:PASS
tests/lab-test.c:1116:test_format_ipv4:PASS
tests/lab-test.c:1117:test_format_mac:PASS
tests/lab-test.c:1118:test_format_tcp_flags:PASS
tests/lab-test.c:1120:test_decode_malformed_ethernet:PASS
tests/lab-test.c:1121:test_decode_other_ethertype:PASS
tests/lab-test.c:1122:test_decode_arp:PASS
tests/lab-test.c:1123:test_decode_malformed_arp_short:PASS
tests/lab-test.c:1124:test_decode_malformed_arp_not_ipv4_ethernet:PASS
tests/lab-test.c:1125:test_decode_malformed_ipv4_short:PASS
tests/lab-test.c:1126:test_decode_malformed_ipv4_version:PASS
tests/lab-test.c:1127:test_decode_malformed_ipv4_ihl_under_5:PASS
tests/lab-test.c:1128:test_decode_malformed_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1129:test_decode_malformed_ipv4_total_under_header:PASS
tests/lab-test.c:1130:test_decode_malformed_ipv4_total_past_capture:PASS
tests/lab-test.c:1131:test_decode_ipv4_bad_header_cksum:PASS
tests/lab-test.c:1132:test_decode_ipv4_fragment_more_frags:PASS
tests/lab-test.c:1133:test_decode_ipv4_fragment_offset:PASS
tests/lab-test.c:1134:test_decode_ipv4_other_proto:PASS
tests/lab-test.c:1135:test_decode_malformed_tcp_short:PASS
tests/lab-test.c:1136:test_decode_malformed_tcp_offset_under_5:PASS
tests/lab-test.c:1137:test_decode_malformed_tcp_header_past_capture:PASS
tests/lab-test.c:1138:test_decode_malformed_udp_short:PASS
tests/lab-test.c:1139:test_decode_malformed_udp_len_under_8:PASS
tests/lab-test.c:1140:test_decode_malformed_udp_len_past_ip_payload:PASS
tests/lab-test.c:1141:test_decode_udp_ok_and_bad_and_none:PASS
tests/lab-test.c:1142:test_decode_tcp_ok_and_bad:PASS
tests/lab-test.c:1143:test_decode_ipv4_options_moves_transport:PASS
tests/lab-test.c:1144:test_decode_ethernet_padding_ignored:PASS
tests/lab-test.c:1145:test_decode_snaplen_partial:PASS
tests/lab-test.c:1147:test_flow_table_both_directions:PASS
tests/lab-test.c:1148:test_flow_table_grows:PASS
tests/lab-test.c:1150:test_process_capture_both_byte_orders:PASS
tests/lab-test.c:1151:test_process_capture_summary_only:PASS
tests/lab-test.c:1152:test_process_capture_empty:PASS
tests/lab-test.c:1153:test_process_capture_truncated:PASS
tests/lab-test.c:1154:test_process_capture_bad_file_header:PASS
tests/lab-test.c:1155:test_process_capture_negative_time:PASS
tests/lab-test.c:1156:test_sample_malformed_matches_expected:PASS
tests/lab-test.c:1157:test_sample_byte_orders_agree:PASS

-----------------------
61 Tests 0 Failures 0 Ignored 
OK
./build/tests/myapp_t
tests/lab-test.c:1090:test_byte_readers:PASS
tests/lab-test.c:1092:test_pcap_little_endian:PASS
tests/lab-test.c:1093:test_pcap_big_endian:PASS
tests/lab-test.c:1094:test_pcap_empty_capture:PASS
tests/lab-test.c:1095:test_pcap_cut_in_file_header:PASS
tests/lab-test.c:1096:test_pcap_pcapng:PASS
tests/lab-test.c:1097:test_pcap_bad_magic_version_linktype:PASS
tests/lab-test.c:1098:test_pcap_cut_in_record_header:PASS
tests/lab-test.c:1099:test_pcap_cut_in_record_data:PASS
tests/lab-test.c:1100:test_pcap_caplen_more_than_origlen:PASS
tests/lab-test.c:1101:test_pcap_huge_caplen_does_not_overflow:PASS
tests/lab-test.c:1102:test_pcap_strerror:PASS
tests/lab-test.c:1104:test_parse_eth:PASS
tests/lab-test.c:1105:test_parse_arp:PASS
tests/lab-test.c:1106:test_parse_ipv4:PASS
tests/lab-test.c:1107:test_parse_ipv4_with_options:PASS
tests/lab-test.c:1108:test_parse_tcp:PASS
tests/lab-test.c:1109:test_parse_udp:PASS
tests/lab-test.c:1111:test_checksum_rfc1071_example:PASS
tests/lab-test.c:1112:test_checksum_odd_length:PASS
tests/lab-test.c:1113:test_checksum_multiple_carries:PASS
tests/lab-test.c:1114:test_transport_cksum_ok:PASS
tests/lab-test.c:1116:test_format_ipv4:PASS
tests/lab-test.c:1117:test_format_mac:PASS
tests/lab-test.c:1118:test_format_tcp_flags:PASS
tests/lab-test.c:1120:test_decode_malformed_ethernet:PASS
tests/lab-test.c:1121:test_decode_other_ethertype:PASS
tests/lab-test.c:1122:test_decode_arp:PASS
tests/lab-test.c:1123:test_decode_malformed_arp_short:PASS
tests/lab-test.c:1124:test_decode_malformed_arp_not_ipv4_ethernet:PASS
tests/lab-test.c:1125:test_decode_malformed_ipv4_short:PASS
tests/lab-test.c:1126:test_decode_malformed_ipv4_version:PASS
tests/lab-test.c:1127:test_decode_malformed_ipv4_ihl_under_5:PASS
tests/lab-test.c:1128:test_decode_malformed_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1129:test_decode_malformed_ipv4_total_under_header:PASS
tests/lab-test.c:1130:test_decode_malformed_ipv4_total_past_capture:PASS
tests/lab-test.c:1131:test_decode_ipv4_bad_header_cksum:PASS
tests/lab-test.c:1132:test_decode_ipv4_fragment_more_frags:PASS
tests/lab-test.c:1133:test_decode_ipv4_fragment_offset:PASS
tests/lab-test.c:1134:test_decode_ipv4_other_proto:PASS
tests/lab-test.c:1135:test_decode_malformed_tcp_short:PASS
tests/lab-test.c:1136:test_decode_malformed_tcp_offset_under_5:PASS
tests/lab-test.c:1137:test_decode_malformed_tcp_header_past_capture:PASS
tests/lab-test.c:1138:test_decode_malformed_udp_short:PASS
tests/lab-test.c:1139:test_decode_malformed_udp_len_under_8:PASS
tests/lab-test.c:1140:test_decode_malformed_udp_len_past_ip_payload:PASS
tests/lab-test.c:1141:test_decode_udp_ok_and_bad_and_none:PASS
tests/lab-test.c:1142:test_decode_tcp_ok_and_bad:PASS
tests/lab-test.c:1143:test_decode_ipv4_options_moves_transport:PASS
tests/lab-test.c:1144:test_decode_ethernet_padding_ignored:PASS
tests/lab-test.c:1145:test_decode_snaplen_partial:PASS
tests/lab-test.c:1147:test_flow_table_both_directions:PASS
tests/lab-test.c:1148:test_flow_table_grows:PASS
tests/lab-test.c:1150:test_process_capture_both_byte_orders:PASS
tests/lab-test.c:1151:test_process_capture_summary_only:PASS
tests/lab-test.c:1152:test_process_capture_empty:PASS
tests/lab-test.c:1153:test_process_capture_truncated:PASS
tests/lab-test.c:1154:test_process_capture_bad_file_header:PASS
tests/lab-test.c:1155:test_process_capture_negative_time:PASS
tests/lab-test.c:1156:test_sample_malformed_matches_expected:PASS
tests/lab-test.c:1157:test_sample_byte_orders_agree:PASS

-----------------------
61 Tests 0 Failures 0 Ignored 
OK
mkdir -p ./build/report/html
mkdir -p ./build/report/txt
gcovr -r . --html --html-details --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$' -o ./build/report/html/coverage_report.html
gcovr -r . --txt                 --exclude-directories build/tests/harness --exclude '.*main\.c$' --exclude '.*test\.c$'
------------------------------------------------------------------------------
                           GCC Code Coverage Report
Directory: .
------------------------------------------------------------------------------
File                                         Lines     Exec  Cover   Missing
------------------------------------------------------------------------------
src/lab.c                                      370      370   100%
------------------------------------------------------------------------------
TOTAL                                          370      370   100%
------------------------------------------------------------------------------
```

---

## Address Sanitizer Report

This section was generated by running `make leak-test` in the project root directory.

```bash
tests/lab-test.c:1090:test_byte_readers:PASS
tests/lab-test.c:1092:test_pcap_little_endian:PASS
tests/lab-test.c:1093:test_pcap_big_endian:PASS
tests/lab-test.c:1094:test_pcap_empty_capture:PASS
tests/lab-test.c:1095:test_pcap_cut_in_file_header:PASS
tests/lab-test.c:1096:test_pcap_pcapng:PASS
tests/lab-test.c:1097:test_pcap_bad_magic_version_linktype:PASS
tests/lab-test.c:1098:test_pcap_cut_in_record_header:PASS
tests/lab-test.c:1099:test_pcap_cut_in_record_data:PASS
tests/lab-test.c:1100:test_pcap_caplen_more_than_origlen:PASS
tests/lab-test.c:1101:test_pcap_huge_caplen_does_not_overflow:PASS
tests/lab-test.c:1102:test_pcap_strerror:PASS
tests/lab-test.c:1104:test_parse_eth:PASS
tests/lab-test.c:1105:test_parse_arp:PASS
tests/lab-test.c:1106:test_parse_ipv4:PASS
tests/lab-test.c:1107:test_parse_ipv4_with_options:PASS
tests/lab-test.c:1108:test_parse_tcp:PASS
tests/lab-test.c:1109:test_parse_udp:PASS
tests/lab-test.c:1111:test_checksum_rfc1071_example:PASS
tests/lab-test.c:1112:test_checksum_odd_length:PASS
tests/lab-test.c:1113:test_checksum_multiple_carries:PASS
tests/lab-test.c:1114:test_transport_cksum_ok:PASS
tests/lab-test.c:1116:test_format_ipv4:PASS
tests/lab-test.c:1117:test_format_mac:PASS
tests/lab-test.c:1118:test_format_tcp_flags:PASS
tests/lab-test.c:1120:test_decode_malformed_ethernet:PASS
tests/lab-test.c:1121:test_decode_other_ethertype:PASS
tests/lab-test.c:1122:test_decode_arp:PASS
tests/lab-test.c:1123:test_decode_malformed_arp_short:PASS
tests/lab-test.c:1124:test_decode_malformed_arp_not_ipv4_ethernet:PASS
tests/lab-test.c:1125:test_decode_malformed_ipv4_short:PASS
tests/lab-test.c:1126:test_decode_malformed_ipv4_version:PASS
tests/lab-test.c:1127:test_decode_malformed_ipv4_ihl_under_5:PASS
tests/lab-test.c:1128:test_decode_malformed_ipv4_ihl_past_capture:PASS
tests/lab-test.c:1129:test_decode_malformed_ipv4_total_under_header:PASS
tests/lab-test.c:1130:test_decode_malformed_ipv4_total_past_capture:PASS
tests/lab-test.c:1131:test_decode_ipv4_bad_header_cksum:PASS
tests/lab-test.c:1132:test_decode_ipv4_fragment_more_frags:PASS
tests/lab-test.c:1133:test_decode_ipv4_fragment_offset:PASS
tests/lab-test.c:1134:test_decode_ipv4_other_proto:PASS
tests/lab-test.c:1135:test_decode_malformed_tcp_short:PASS
tests/lab-test.c:1136:test_decode_malformed_tcp_offset_under_5:PASS
tests/lab-test.c:1137:test_decode_malformed_tcp_header_past_capture:PASS
tests/lab-test.c:1138:test_decode_malformed_udp_short:PASS
tests/lab-test.c:1139:test_decode_malformed_udp_len_under_8:PASS
tests/lab-test.c:1140:test_decode_malformed_udp_len_past_ip_payload:PASS
tests/lab-test.c:1141:test_decode_udp_ok_and_bad_and_none:PASS
tests/lab-test.c:1142:test_decode_tcp_ok_and_bad:PASS
tests/lab-test.c:1143:test_decode_ipv4_options_moves_transport:PASS
tests/lab-test.c:1144:test_decode_ethernet_padding_ignored:PASS
tests/lab-test.c:1145:test_decode_snaplen_partial:PASS
tests/lab-test.c:1147:test_flow_table_both_directions:PASS
tests/lab-test.c:1148:test_flow_table_grows:PASS
tests/lab-test.c:1150:test_process_capture_both_byte_orders:PASS
tests/lab-test.c:1151:test_process_capture_summary_only:PASS
tests/lab-test.c:1152:test_process_capture_empty:PASS
tests/lab-test.c:1153:test_process_capture_truncated:PASS
tests/lab-test.c:1154:test_process_capture_bad_file_header:PASS
tests/lab-test.c:1155:test_process_capture_negative_time:PASS
tests/lab-test.c:1156:test_sample_malformed_matches_expected:PASS
tests/lab-test.c:1157:test_sample_byte_orders_agree:PASS

-----------------------
61 Tests 0 Failures 0 Ignored 
OK
```

---

## Src Files
### lab.c

```c

#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ================================================================== */
/* Byte readers: every value is built one byte at a time with shifts. */
/* ================================================================== */

uint16_t rd16be(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[0] << 8) | (unsigned)p[1]);
}

uint32_t rd32be(const uint8_t *p)
{
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

uint16_t rd16le(const uint8_t *p)
{
  return (uint16_t)(((unsigned)p[1] << 8) | (unsigned)p[0]);
}

uint32_t rd32le(const uint8_t *p)
{
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

/* ================================================================== */
/* Layer 1: pcap reader                                                */
/* ================================================================== */

static uint16_t r_rd16(const pcap_reader *r, const uint8_t *p)
{
  return r->big_endian ? rd16be(p) : rd16le(p);
}

static uint32_t r_rd32(const pcap_reader *r, const uint8_t *p)
{
  return r->big_endian ? rd32be(p) : rd32le(p);
}

pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len)
{
  memset(r, 0, sizeof *r);
  r->buf = buf;
  r->len = len;

  if (len >= 4 && buf[0] == 0x0a && buf[1] == 0x0d && buf[2] == 0x0d &&
      buf[3] == 0x0a)
  {
    return PCAP_ERR_PCAPNG;
  }
  if (len < PCAP_FILE_HDR_LEN)
  {
    return PCAP_ERR_SHORT_HEADER;
  }

  if (rd32le(buf) == PCAP_MAGIC)
  {
    r->big_endian = false;
  }
  else if (rd32be(buf) == PCAP_MAGIC)
  {
    r->big_endian = true;
  }
  else
  {
    return PCAP_ERR_MAGIC;
  }

  r->major = r_rd16(r, buf + 4);
  r->minor = r_rd16(r, buf + 6);
  r->snaplen = r_rd32(r, buf + 16);
  r->linktype = r_rd32(r, buf + 20);
  if (r->major != 2)
  {
    return PCAP_ERR_VERSION;
  }
  if (r->linktype != PCAP_LINKTYPE_ETHERNET)
  {
    return PCAP_ERR_LINKTYPE;
  }
  r->off = PCAP_FILE_HDR_LEN;
  return PCAP_OK;
}

pcap_status pcap_next(pcap_reader *r, pcap_record *rec)
{
  if (r->off >= r->len)
  {
    return PCAP_END;
  }
  r->frame++;

  size_t left = r->len - r->off;
  if (left < PCAP_REC_HDR_LEN)
  {
    return PCAP_ERR_RECORD_HEADER;
  }
  const uint8_t *h = r->buf + r->off;
  uint32_t caplen = r_rd32(r, h + 8);
  uint32_t origlen = r_rd32(r, h + 12);
  left -= PCAP_REC_HDR_LEN;

  if (caplen > origlen)
  {
    return PCAP_ERR_CAPLEN;
  }
  if (caplen > left)
  {
    return PCAP_ERR_RECORD_DATA;
  }

  rec->ts_sec = r_rd32(r, h);
  rec->ts_usec = r_rd32(r, h + 4);
  rec->caplen = caplen;
  rec->origlen = origlen;
  rec->data = h + PCAP_REC_HDR_LEN;
  r->off += PCAP_REC_HDR_LEN + (size_t)caplen;
  return PCAP_OK;
}

const char *pcap_strerror(pcap_status s)
{
  switch (s)
  {
  case PCAP_OK:
    return "ok";
  case PCAP_END:
    return "end of capture";
  case PCAP_ERR_PCAPNG:
    return "this is a pcapng file, not pcap; save it as "
           "Wireshark/tcpdump/... - pcap";
  case PCAP_ERR_SHORT_HEADER:
    return "file is shorter than the 24 byte pcap file header";
  case PCAP_ERR_MAGIC:
    return "bad magic number, not a pcap file";
  case PCAP_ERR_VERSION:
    return "unsupported pcap major version (expected 2)";
  case PCAP_ERR_LINKTYPE:
    return "link type is not Ethernet (1)";
  case PCAP_ERR_RECORD_HEADER:
    return "record header runs past end of file";
  case PCAP_ERR_RECORD_DATA:
    return "record data runs past end of file";
  case PCAP_ERR_CAPLEN:
    return "captured length is more than original length";
  }
  return "unknown error";
}

/* ================================================================== */
/* Layer 2: header parsers                                             */
/* ================================================================== */

hdr_status parse_eth(const uint8_t *p, size_t len, eth_hdr *h)
{
  if (len < ETH_HDR_LEN)
  {
    return HDR_SHORT;
  }
  memcpy(h->dst, p, 6);
  memcpy(h->src, p + 6, 6);
  h->type = rd16be(p + 12);
  return HDR_OK;
}

hdr_status parse_arp(const uint8_t *p, size_t len, arp_hdr *h)
{
  if (len < ARP_LEN)
  {
    return HDR_SHORT;
  }
  h->htype = rd16be(p);
  h->ptype = rd16be(p + 2);
  h->hlen = p[4];
  h->plen = p[5];
  h->op = rd16be(p + 6);
  memcpy(h->sha, p + 8, 6);
  h->spa = rd32be(p + 14);
  memcpy(h->tha, p + 18, 6);
  h->tpa = rd32be(p + 24);
  if (h->htype != 1 || h->ptype != ETHERTYPE_IPV4 || h->hlen != 6 ||
      h->plen != 4)
  {
    return HDR_ILLEGAL;
  }
  return HDR_OK;
}

hdr_status parse_ipv4(const uint8_t *p, size_t len, bool snapped,
                      ipv4_hdr *h)
{
  if (len < IPV4_MIN_HDR_LEN)
  {
    return HDR_SHORT;
  }
  h->version = (uint8_t)(p[0] >> 4);
  h->hdr_len = (uint8_t)((p[0] & 0x0fu) * 4u);
  h->tos = p[1];
  h->total_len = rd16be(p + 2);
  h->id = rd16be(p + 4);
  uint16_t ff = rd16be(p + 6);
  h->dont_frag = (ff & 0x4000u) != 0;
  h->more_frags = (ff & 0x2000u) != 0;
  h->frag_off = (uint16_t)(ff & 0x1fffu);
  h->ttl = p[8];
  h->proto = p[9];
  h->cksum = rd16be(p + 10);
  h->src = rd32be(p + 12);
  h->dst = rd32be(p + 16);

  if (h->version != 4 || h->hdr_len < IPV4_MIN_HDR_LEN)
  {
    return HDR_ILLEGAL;
  }
  if (h->hdr_len > len)
  {
    return HDR_SHORT;
  }
  if (h->total_len < h->hdr_len)
  {
    return HDR_ILLEGAL;
  }
  if (h->total_len > len && !snapped)
  {
    return HDR_SHORT;
  }
  return HDR_OK;
}

hdr_status parse_tcp(const uint8_t *p, size_t len, tcp_hdr *h)
{
  if (len < TCP_MIN_HDR_LEN)
  {
    return HDR_SHORT;
  }
  h->sport = rd16be(p);
  h->dport = rd16be(p + 2);
  h->seq = rd32be(p + 4);
  h->ack = rd32be(p + 8);
  h->hdr_len = (uint8_t)((p[12] >> 4) * 4u);
  h->flags = p[13];
  h->win = rd16be(p + 14);
  h->cksum = rd16be(p + 16);
  h->urg = rd16be(p + 18);
  if (h->hdr_len < TCP_MIN_HDR_LEN)
  {
    return HDR_ILLEGAL;
  }
  if (h->hdr_len > len)
  {
    return HDR_SHORT;
  }
  return HDR_OK;
}

hdr_status parse_udp(const uint8_t *p, size_t len, size_t ip_payload,
                     udp_hdr *h)
{
  if (len < UDP_HDR_LEN)
  {
    return HDR_SHORT;
  }
  h->sport = rd16be(p);
  h->dport = rd16be(p + 2);
  h->len = rd16be(p + 4);
  h->cksum = rd16be(p + 6);
  if (h->len < UDP_HDR_LEN || h->len > ip_payload)
  {
    return HDR_ILLEGAL;
  }
  return HDR_OK;
}

/* ================================================================== */
/* Layer 2: Internet checksum                                          */
/* ================================================================== */

uint32_t csum_add(const uint8_t *p, size_t len, uint32_t sum)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += rd16be(p + i);
    /* Fold as we go so a long buffer can never overflow 32 bits. */
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  if (i < len)
  {
    sum += (uint32_t)p[i] << 8;
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return sum;
}

uint16_t csum_fold(uint32_t sum)
{
  while (sum >> 16)
  {
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  return (uint16_t)sum;
}

uint16_t inet_checksum(const uint8_t *p, size_t len)
{
  return (uint16_t)~csum_fold(csum_add(p, len, 0));
}

bool transport_cksum_ok(uint32_t src, uint32_t dst, uint8_t proto,
                        const uint8_t *seg, size_t len)
{
  /* A TCP or UDP segment inside IPv4 can never exceed 65535 bytes. */
  if (len > 0xffffu)
  {
    return false;
  }
  const uint8_t pseudo[12] = {
      (uint8_t)(src >> 24), (uint8_t)(src >> 16), (uint8_t)(src >> 8),
      (uint8_t)src,         (uint8_t)(dst >> 24), (uint8_t)(dst >> 16),
      (uint8_t)(dst >> 8),  (uint8_t)dst,         0,
      proto,                (uint8_t)(len >> 8),  (uint8_t)len};
  uint32_t sum = csum_add(pseudo, sizeof pseudo, 0);
  sum = csum_add(seg, len, sum);
  return csum_fold(sum) == 0xffffu;
}

/* ================================================================== */
/* Layer 2: formatting                                                 */
/* ================================================================== */

void format_ipv4(uint32_t ip, char *buf, size_t bufsz)
{
  snprintf(buf, bufsz, "%u.%u.%u.%u", (unsigned)(ip >> 24) & 0xffu,
           (unsigned)(ip >> 16) & 0xffu, (unsigned)(ip >> 8) & 0xffu,
           (unsigned)ip & 0xffu);
}

void format_mac(const uint8_t *m, char *buf, size_t bufsz)
{
  snprintf(buf, bufsz, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2],
           m[3], m[4], m[5]);
}

void format_tcp_flags(uint8_t flags, char *buf, size_t bufsz)
{
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {{0x01, 'F'}, {0x02, 'S'}, {0x04, 'R'}, {0x08, 'P'},
               {0x20, 'U'}, {0x40, 'E'}, {0x80, 'W'}};
  char tmp[FLAGS_STR_LEN];
  size_t n = 0;

  if (flags == 0)
  {
    snprintf(buf, bufsz, "none");
    return;
  }
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      tmp[n++] = order[i].letter;
    }
  }
  if (flags & 0x10u)
  {
    tmp[n++] = '.';
  }
  tmp[n] = '\0';
  snprintf(buf, bufsz, "%s", tmp);
}

/* ================================================================== */
/* Layer 3: decoding one frame                                         */
/* ================================================================== */

static void decode_arp(const uint8_t *p, size_t len, char *out, size_t outsz)
{
  arp_hdr a;
  if (parse_arp(p, len, &a) != HDR_OK)
  {
    snprintf(out, outsz, "malformed ARP");
    return;
  }
  char spa[IP_STR_LEN], tpa[IP_STR_LEN], sha[MAC_STR_LEN];
  format_ipv4(a.spa, spa, sizeof spa);
  format_ipv4(a.tpa, tpa, sizeof tpa);
  format_mac(a.sha, sha, sizeof sha);

  if (a.op == 1)
  {
    snprintf(out, outsz, "ARP request who-has %s tell %s", tpa, spa);
  }
  else if (a.op == 2)
  {
    snprintf(out, outsz, "ARP reply %s is-at %s", spa, sha);
  }
  else
  {
    snprintf(out, outsz, "ARP op=%u", (unsigned)a.op);
  }
}

static void set_key(flow_key *key, uint8_t proto, const ipv4_hdr *ip,
                    uint16_t sport, uint16_t dport)
{
  key->proto = proto;
  key->src_ip = ip->src;
  key->dst_ip = ip->dst;
  key->src_port = sport;
  key->dst_port = dport;
}

/*
 * seg      start of the transport header
 * seg_cap  transport bytes captured (never past the IPv4 total length)
 * seg_len  transport bytes according to the IPv4 total length
 */
static bool decode_tcp(const ipv4_hdr *ip, const uint8_t *seg, size_t seg_cap,
                       size_t seg_len, char *out, size_t outsz,
                       flow_key *key)
{
  tcp_hdr t;
  if (parse_tcp(seg, seg_cap, &t) != HDR_OK)
  {
    snprintf(out, outsz, "malformed TCP");
    return false;
  }

  const char *ck;
  if (seg_cap < seg_len)
  {
    ck = "partial";
  }
  else
  {
    ck = transport_cksum_ok(ip->src, ip->dst, IPPROTO_TCP_NUM, seg, seg_len)
             ? "ok"
             : "bad";
  }

  char s[IP_STR_LEN], d[IP_STR_LEN], fl[FLAGS_STR_LEN];
  format_ipv4(ip->src, s, sizeof s);
  format_ipv4(ip->dst, d, sizeof d);
  format_tcp_flags(t.flags, fl, sizeof fl);
  snprintf(out, outsz,
           "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
           " win=%u len=%zu cksum=%s",
           s, (unsigned)t.sport, d, (unsigned)t.dport, fl, t.seq, t.ack,
           (unsigned)t.win, seg_len - t.hdr_len, ck);
  set_key(key, IPPROTO_TCP_NUM, ip, t.sport, t.dport);
  return true;
}

static bool decode_udp(const ipv4_hdr *ip, const uint8_t *seg, size_t seg_cap,
                       size_t seg_len, char *out, size_t outsz,
                       flow_key *key)
{
  udp_hdr u;
  if (parse_udp(seg, seg_cap, seg_len, &u) != HDR_OK)
  {
    snprintf(out, outsz, "malformed UDP");
    return false;
  }

  const char *ck;
  if (u.cksum == 0)
  {
    ck = "none";
  }
  else if (u.len > seg_cap)
  {
    ck = "partial";
  }
  else
  {
    ck = transport_cksum_ok(ip->src, ip->dst, IPPROTO_UDP_NUM, seg, u.len)
             ? "ok"
             : "bad";
  }

  char s[IP_STR_LEN], d[IP_STR_LEN];
  format_ipv4(ip->src, s, sizeof s);
  format_ipv4(ip->dst, d, sizeof d);
  snprintf(out, outsz, "UDP %s:%u > %s:%u len=%u cksum=%s", s,
           (unsigned)u.sport, d, (unsigned)u.dport,
           (unsigned)u.len - UDP_HDR_LEN, ck);
  set_key(key, IPPROTO_UDP_NUM, ip, u.sport, u.dport);
  return true;
}

static bool decode_ipv4(const uint8_t *p, size_t len, bool snapped,
                        char *out, size_t outsz, flow_key *key)
{
  ipv4_hdr ip;
  if (parse_ipv4(p, len, snapped, &ip) != HDR_OK)
  {
    snprintf(out, outsz, "malformed IPv4");
    return false;
  }

  char s[IP_STR_LEN], d[IP_STR_LEN];
  format_ipv4(ip.src, s, sizeof s);
  format_ipv4(ip.dst, d, sizeof d);

  if (inet_checksum(p, ip.hdr_len) != 0)
  {
    snprintf(out, outsz, "IPv4 %s > %s proto=%u bad-header-cksum", s, d,
             (unsigned)ip.proto);
    return false;
  }
  if (ip.more_frags || ip.frag_off != 0)
  {
    snprintf(out, outsz, "IPv4 %s > %s proto=%u fragment", s, d,
             (unsigned)ip.proto);
    return false;
  }

  /* Bytes past the total length are Ethernet padding: never look at them. */
  size_t have = ip.total_len < len ? ip.total_len : len;
  const uint8_t *seg = p + ip.hdr_len;
  size_t seg_cap = have - ip.hdr_len;
  size_t seg_len = (size_t)ip.total_len - ip.hdr_len;

  if (ip.proto == IPPROTO_TCP_NUM)
  {
    return decode_tcp(&ip, seg, seg_cap, seg_len, out, outsz, key);
  }
  if (ip.proto == IPPROTO_UDP_NUM)
  {
    return decode_udp(&ip, seg, seg_cap, seg_len, out, outsz, key);
  }
  snprintf(out, outsz, "IPv4 %s > %s proto=%u", s, d, (unsigned)ip.proto);
  return false;
}

bool decode_frame(const uint8_t *data, uint32_t caplen, uint32_t origlen,
                  char *out, size_t outsz, flow_key *key)
{
  eth_hdr eth;
  if (parse_eth(data, caplen, &eth) != HDR_OK)
  {
    snprintf(out, outsz, "malformed Ethernet");
    return false;
  }

  const uint8_t *payload = data + ETH_HDR_LEN;
  size_t plen = (size_t)caplen - ETH_HDR_LEN;

  switch (eth.type)
  {
  case ETHERTYPE_ARP:
    decode_arp(payload, plen, out, outsz);
    return false;
  case ETHERTYPE_IPV4:
    return decode_ipv4(payload, plen, caplen < origlen, out, outsz, key);
  default:
    snprintf(out, outsz, "Ethernet type=0x%04x", (unsigned)eth.type);
    return false;
  }
}

/* ================================================================== */
/* Layer 3: flow table                                                 */
/* ================================================================== */

static bool same_flow(const flow_key *a, const flow_key *b)
{
  if (a->proto != b->proto)
  {
    return false;
  }
  bool fwd = a->src_ip == b->src_ip && a->src_port == b->src_port &&
             a->dst_ip == b->dst_ip && a->dst_port == b->dst_port;
  bool rev = a->src_ip == b->dst_ip && a->src_port == b->dst_port &&
             a->dst_ip == b->src_ip && a->dst_port == b->src_port;
  return fwd || rev;
}

int flow_table_add(flow_table *t, const flow_key *key, uint32_t origlen)
{
  for (size_t i = 0; i < t->count; i++)
  {
    if (same_flow(&t->items[i].key, key))
    {
      t->items[i].packets++;
      t->items[i].bytes += origlen;
      return 0;
    }
  }

  if (t->count == t->cap)
  {
    size_t ncap = t->cap ? t->cap * 2 : 8;
    flow *n = realloc(t->items, ncap * sizeof *n);
    if (n == NULL) // GCOVR_EXCL_START
    {
      return -1;
    } // GCOVR_EXCL_STOP
    t->items = n;
    t->cap = ncap;
  }
  t->items[t->count].key = *key;
  t->items[t->count].packets = 1;
  t->items[t->count].bytes = origlen;
  t->count++;
  return 0;
}

void flow_table_free(flow_table *t)
{
  free(t->items);
  t->items = NULL;
  t->count = 0;
  t->cap = 0;
}

void flow_table_print(const flow_table *t, FILE *out)
{
  for (size_t i = 0; i < t->count; i++)
  {
    const flow *f = &t->items[i];
    char a[IP_STR_LEN], b[IP_STR_LEN];
    format_ipv4(f->key.src_ip, a, sizeof a);
    format_ipv4(f->key.dst_ip, b, sizeof b);
    fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
            f->key.proto == IPPROTO_TCP_NUM ? "TCP" : "UDP", a,
            (unsigned)f->key.src_port, b, (unsigned)f->key.dst_port,
            f->packets, f->bytes);
  }
}

/* ================================================================== */
/* Layer 3: the whole capture                                          */
/* ================================================================== */

/* Print a time difference in microseconds as seconds with 6 decimals. */
static void print_rel_time(FILE *out, int64_t us)
{
  const char *sign = us < 0 ? "-" : "";
  uint64_t mag = us < 0 ? (uint64_t)0 - (uint64_t)us : (uint64_t)us;
  fprintf(out, "%s%" PRIu64 ".%06" PRIu64, sign, mag / 1000000u,
          mag % 1000000u);
}

int process_capture(const uint8_t *buf, size_t len, bool summary_only,
                    FILE *out, FILE *err)
{
  pcap_reader r;
  pcap_status st = pcap_open(&r, buf, len);
  if (st != PCAP_OK)
  {
    fprintf(err, "error: %s\n", pcap_strerror(st));
    return EXIT_BADFILE;
  }

  flow_table flows = {0};
  pcap_record rec;
  int64_t first_us = 0;
  int status = EXIT_OK;

  while ((st = pcap_next(&r, &rec)) == PCAP_OK)
  {
    int64_t now_us = (int64_t)rec.ts_sec * 1000000 + (int64_t)rec.ts_usec;
    if (r.frame == 1)
    {
      first_us = now_us;
    }

    char desc[DESC_MAX];
    flow_key key;
    if (decode_frame(rec.data, rec.caplen, rec.origlen, desc, sizeof desc,
                     &key) &&
        flow_table_add(&flows, &key, rec.origlen) != 0)
    {
      fprintf(err, "error: out of memory\n"); // GCOVR_EXCL_LINE
      status = EXIT_BADFILE;                  // GCOVR_EXCL_LINE
      break;                                  // GCOVR_EXCL_LINE
    }

    if (!summary_only)
    {
      fprintf(out, "%lu ", r.frame);
      print_rel_time(out, now_us - first_us);
      fprintf(out, " %s\n", desc);
    }
  }

  if (status == EXIT_OK && st != PCAP_END)
  {
    fflush(out); /* keep the frame lines ahead of the error message */
    fprintf(err, "error: frame %lu: %s\n", r.frame, pcap_strerror(st));
    status = EXIT_BADFILE;
  }

  if (status == EXIT_OK)
  {
    if (!summary_only)
    {
      fprintf(out, "\n");
    }
    flow_table_print(&flows, out);
  }
  flow_table_free(&flows);
  return status;
}

```

### lab.h

```c

#ifndef LAB_H
#define LAB_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* Exit codes for the program. */
#define EXIT_OK 0
#define EXIT_USAGE 1
#define EXIT_BADFILE 2

/* ================================================================== */
/* Layer 1: the pcap reader                                            */
/*                                                                     */
/* Works on a capture that is already in memory. Never touches a file. */
/* ================================================================== */

#define PCAP_FILE_HDR_LEN 24
#define PCAP_REC_HDR_LEN 16
#define PCAP_MAGIC 0xa1b2c3d4u
#define PCAP_LINKTYPE_ETHERNET 1u

/** Result of opening a capture or reading the next record. */
typedef enum
{
  PCAP_OK = 0,           /* success */
  PCAP_END,              /* no more records: the whole file was read */
  PCAP_ERR_PCAPNG,       /* file is pcapng, not pcap */
  PCAP_ERR_SHORT_HEADER, /* shorter than the 24 byte file header */
  PCAP_ERR_MAGIC,        /* magic number wrong in both byte orders */
  PCAP_ERR_VERSION,      /* major version is not 2 */
  PCAP_ERR_LINKTYPE,     /* link type is not 1 (Ethernet) */
  PCAP_ERR_RECORD_HEADER,/* a record header runs past the end of file */
  PCAP_ERR_RECORD_DATA,  /* a record's data runs past the end of file */
  PCAP_ERR_CAPLEN        /* captured length is more than original length */
} pcap_status;

/** State of a capture being read. */
typedef struct
{
  const uint8_t *buf;  /* the whole file */
  size_t len;          /* bytes in buf */
  size_t off;          /* offset of the next record header */
  bool big_endian;     /* byte order of the pcap headers */
  uint16_t major;
  uint16_t minor;
  uint32_t snaplen;
  uint32_t linktype;
  unsigned long frame; /* number of the record last attempted (1-based) */
} pcap_reader;

/** One captured frame. data points into the reader's buffer. */
typedef struct
{
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t caplen;
  uint32_t origlen;
  const uint8_t *data; /* caplen bytes */
} pcap_record;

/**
 * @brief Check the file header of an in-memory capture and get ready to
 * hand out its records.
 *
 * @param r   reader to initialise
 * @param buf the file's bytes (not copied; must outlive the reader)
 * @param len number of bytes in buf
 * @return PCAP_OK, or the reason the file header is not acceptable
 */
pcap_status pcap_open(pcap_reader *r, const uint8_t *buf, size_t len);

/**
 * @brief Hand out the next record.
 *
 * @param r   an opened reader
 * @param rec filled in when PCAP_OK is returned
 * @return PCAP_OK, PCAP_END at a clean end of file, or an error; after an
 *         error r->frame is the number of the bad record
 */
pcap_status pcap_next(pcap_reader *r, pcap_record *rec);

/** @brief A human readable description of a pcap_status. */
const char *pcap_strerror(pcap_status s);

/* ================================================================== */
/* Layer 2: header parsers, checksum, formatting                      */
/*                                                                     */
/* Every parser takes a pointer and a length and never looks past it. */
/* No I/O and no allocation.                                           */
/* ================================================================== */

#define ETH_HDR_LEN 14
#define ARP_LEN 28
#define IPV4_MIN_HDR_LEN 20
#define TCP_MIN_HDR_LEN 20
#define UDP_HDR_LEN 8

#define ETHERTYPE_IPV4 0x0800u
#define ETHERTYPE_ARP 0x0806u
#define IPPROTO_TCP_NUM 6u
#define IPPROTO_UDP_NUM 17u

/* Buffer sizes for the formatters, including the terminating NUL. */
#define IP_STR_LEN 16
#define MAC_STR_LEN 18
#define FLAGS_STR_LEN 16

/** Result of parsing one header. */
typedef enum
{
  HDR_OK = 0,  /* parsed */
  HDR_SHORT,   /* the header does not fit in the bytes given */
  HDR_ILLEGAL  /* the header fits but its fields are not legal */
} hdr_status;

/** @brief Read a 16 bit big endian value, one byte at a time. */
uint16_t rd16be(const uint8_t *p);
/** @brief Read a 32 bit big endian value, one byte at a time. */
uint32_t rd32be(const uint8_t *p);
/** @brief Read a 16 bit little endian value, one byte at a time. */
uint16_t rd16le(const uint8_t *p);
/** @brief Read a 32 bit little endian value, one byte at a time. */
uint32_t rd32le(const uint8_t *p);

typedef struct
{
  uint8_t dst[6];
  uint8_t src[6];
  uint16_t type;
} eth_hdr;

typedef struct
{
  uint16_t htype;
  uint16_t ptype;
  uint8_t hlen;
  uint8_t plen;
  uint16_t op;
  uint8_t sha[6];
  uint32_t spa;
  uint8_t tha[6];
  uint32_t tpa;
} arp_hdr;

typedef struct
{
  uint8_t version;
  uint8_t hdr_len;    /* IHL x 4, in bytes */
  uint8_t tos;
  uint16_t total_len;
  uint16_t id;
  bool dont_frag;
  bool more_frags;
  uint16_t frag_off;  /* in 8 byte units, as in the header */
  uint8_t ttl;
  uint8_t proto;
  uint16_t cksum;
  uint32_t src;
  uint32_t dst;
} ipv4_hdr;

typedef struct
{
  uint16_t sport;
  uint16_t dport;
  uint32_t seq;
  uint32_t ack;
  uint8_t hdr_len;    /* data offset x 4, in bytes */
  uint8_t flags;      /* CWR ECE URG ACK PSH RST SYN FIN */
  uint16_t win;
  uint16_t cksum;
  uint16_t urg;
} tcp_hdr;

typedef struct
{
  uint16_t sport;
  uint16_t dport;
  uint16_t len;       /* header plus payload */
  uint16_t cksum;
} udp_hdr;

/**
 * @brief Parse an Ethernet II header.
 * @return HDR_SHORT if len < 14
 */
hdr_status parse_eth(const uint8_t *p, size_t len, eth_hdr *h);

/**
 * @brief Parse an ARP message.
 * @return HDR_SHORT if len < 28, HDR_ILLEGAL if it is not IPv4 over
 *         Ethernet
 */
hdr_status parse_arp(const uint8_t *p, size_t len, arp_hdr *h);

/**
 * @brief Parse an IPv4 header (does not verify the header checksum).
 *
 * @param p       start of the IPv4 header
 * @param len     captured bytes from p on
 * @param snapped true if the frame was cut short by the snaplen, in which
 *                case a total length past len is allowed
 * @return HDR_SHORT if fewer than 20 bytes, the IHL runs past len, or the
 *         total length runs past len and the frame was not snapped;
 *         HDR_ILLEGAL if the version is not 4, the IHL is under 5, or the
 *         total length is shorter than the header
 */
hdr_status parse_ipv4(const uint8_t *p, size_t len, bool snapped,
                      ipv4_hdr *h);

/**
 * @brief Parse a TCP header.
 * @param len captured transport bytes (never past the IPv4 total length)
 * @return HDR_SHORT if len < 20 or the data offset runs past len;
 *         HDR_ILLEGAL if the data offset is under 5
 */
hdr_status parse_tcp(const uint8_t *p, size_t len, tcp_hdr *h);

/**
 * @brief Parse a UDP header.
 * @param len         captured transport bytes
 * @param ip_payload  transport bytes according to the IPv4 total length
 * @return HDR_SHORT if len < 8; HDR_ILLEGAL if the UDP length is under 8
 *         or longer than ip_payload
 */
hdr_status parse_udp(const uint8_t *p, size_t len, size_t ip_payload,
                     udp_hdr *h);

/**
 * @brief Add the 16 bit big endian words of a buffer to a one's complement
 * running sum. An odd trailing byte is padded with a zero.
 */
uint32_t csum_add(const uint8_t *p, size_t len, uint32_t sum);

/** @brief Fold a running sum to 16 bits with end around carry. */
uint16_t csum_fold(uint32_t sum);

/**
 * @brief The Internet checksum of a buffer: the one's complement of the
 * one's complement sum. Over a buffer that holds a correct checksum
 * field the result is 0.
 */
uint16_t inet_checksum(const uint8_t *p, size_t len);

/**
 * @brief Verify a TCP or UDP checksum over the IPv4 pseudo header and len
 * bytes of segment.
 * @return true if it verifies
 */
bool transport_cksum_ok(uint32_t src, uint32_t dst, uint8_t proto,
                        const uint8_t *seg, size_t len);

/** @brief Write an IPv4 address as a dotted quad. */
void format_ipv4(uint32_t ip, char *buf, size_t bufsz);

/** @brief Write six bytes as a lowercase colon separated MAC address. */
void format_mac(const uint8_t *mac, char *buf, size_t bufsz);

/**
 * @brief Write TCP flags as letters FSRPUEW then '.' for ACK, or "none".
 */
void format_tcp_flags(uint8_t flags, char *buf, size_t bufsz);

/* ================================================================== */
/* Layer 3: decoding and reporting                                     */
/* ================================================================== */

/* Big enough for the longest description line we produce. */
#define DESC_MAX 256

/** The transport flow a frame belongs to, as seen in that frame. */
typedef struct
{
  uint8_t proto; /* 6 or 17 */
  uint32_t src_ip;
  uint32_t dst_ip;
  uint16_t src_port;
  uint16_t dst_port;
} flow_key;

/**
 * @brief Walk one Ethernet frame down the stack and produce its
 * description (without frame number or time).
 *
 * @param data    the captured frame bytes
 * @param caplen  number of captured bytes
 * @param origlen the frame's length on the wire
 * @param out     buffer for the description
 * @param outsz   size of out
 * @param key     filled in when the frame produced a TCP or UDP line
 * @return true if the frame produced a TCP or UDP line
 */
bool decode_frame(const uint8_t *data, uint32_t caplen, uint32_t origlen,
                  char *out, size_t outsz, flow_key *key);

/** One row of the flow summary. Side A is key.src_*. */
typedef struct
{
  flow_key key;
  uint64_t packets;
  uint64_t bytes;
} flow;

/** Flows in the order they were first seen. Zero-initialise before use. */
typedef struct
{
  flow *items;
  size_t count;
  size_t cap;
} flow_table;

/**
 * @brief Count one frame against its flow (either direction), adding a new
 * flow if this is the first frame of it.
 * @return 0 on success, -1 if memory ran out
 */
int flow_table_add(flow_table *t, const flow_key *key, uint32_t origlen);

/** @brief Free a flow table's memory and reset it to empty. */
void flow_table_free(flow_table *t);

/** @brief Print one line per flow. */
void flow_table_print(const flow_table *t, FILE *out);

/**
 * @brief Run a whole in-memory capture and write the report.
 *
 * @param buf          the file's bytes
 * @param len          number of bytes in buf
 * @param summary_only print only the flow summary (-s)
 * @param out          where frame lines and the summary go
 * @param err          where error messages go
 * @return EXIT_OK if the whole capture was read, EXIT_BADFILE otherwise
 */
int process_capture(const uint8_t *buf, size_t len, bool summary_only,
                    FILE *out, FILE *err);

#endif // LAB_H

```

### main.c

```c

#include "lab.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *f)
{
  fprintf(f, "Usage: myapp [-s] <capture>\n"
             "\n"
             "  -s         print only the flow summary\n"
             "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read a whole file into a malloc'd buffer. Returns 0 on success. */
static int read_file(const char *path, uint8_t **out, size_t *out_len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
  {
    return -1;
  }

  size_t cap = 65536, len = 0;
  uint8_t *buf = malloc(cap);
  if (buf == NULL)
  {
    fclose(f);
    return -1;
  }

  for (;;)
  {
    if (len == cap)
    {
      size_t ncap = cap * 2;
      uint8_t *n = realloc(buf, ncap);
      if (n == NULL)
      {
        free(buf);
        fclose(f);
        errno = ENOMEM;
        return -1;
      }
      buf = n;
      cap = ncap;
    }
    size_t got = fread(buf + len, 1, cap - len, f);
    len += got;
    if (got == 0)
    {
      break;
    }
  }

  int failed = ferror(f);
  fclose(f);
  if (failed)
  {
    free(buf);
    errno = EIO;
    return -1;
  }
  *out = buf;
  *out_len = len;
  return 0;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return EXIT_OK;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    switch (opt)
    {
    case 's':
      summary_only = true;
      break;
    default:
      usage(stderr);
      return EXIT_USAGE;
    }
  }

  if (optind != argc - 1)
  {
    usage(stderr);
    return EXIT_USAGE;
  }

  const char *path = argv[optind];
  uint8_t *buf = NULL;
  size_t len = 0;
  if (read_file(path, &buf, &len) != 0)
  {
    fprintf(stderr, "%s: %s\n", path, strerror(errno));
    return EXIT_BADFILE;
  }

  int rc = process_capture(buf, len, summary_only, stdout, stderr);
  free(buf);
  return rc;
}

```

## Tests Files
### lab-test.c

```c

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

void setUp(void) {}
void tearDown(void) {}

/* ================================================================== */
/* Helpers for building frames and captures                            */
/* ================================================================== */

#define SRC_IP 0x0a000001u /* 10.0.0.1 */
#define DST_IP 0x0a000002u /* 10.0.0.2 */

static void put16(uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void put32(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void put32le(uint8_t *p, uint32_t v)
{
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}

static void put16le(uint8_t *p, uint16_t v)
{
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}

/* Recompute the IPv4 header checksum of the header at ip. */
static void fix_ip_cksum(uint8_t *ip)
{
  size_t hlen = (size_t)(ip[0] & 0x0f) * 4;
  put16(ip + 10, 0);
  put16(ip + 10, inet_checksum(ip, hlen));
}

/*
 * Write Ethernet + IPv4 into f. The IPv4 header is ihl 32-bit words long
 * (options are NOPs) and claims seg_len bytes of transport data. Returns
 * the offset of the transport header within f.
 */
static size_t mk_ip(uint8_t *f, unsigned ihl, uint8_t proto, size_t seg_len)
{
  size_t hlen = ihl * 4u;
  memset(f, 0, 14 + hlen);
  put16(f + 12, ETHERTYPE_IPV4);
  uint8_t *ip = f + 14;
  ip[0] = (uint8_t)(0x40 | ihl);
  put16(ip + 2, (uint16_t)(hlen + seg_len));
  ip[8] = 64;
  ip[9] = proto;
  put32(ip + 12, SRC_IP);
  put32(ip + 16, DST_IP);
  memset(ip + 20, 0x01, hlen - 20); /* NOP options */
  fix_ip_cksum(ip);
  return 14 + hlen;
}

/* Fill in a correct TCP or UDP checksum for the segment at seg. */
static void fix_l4_cksum(uint8_t *seg, size_t len, uint8_t proto)
{
  size_t at = proto == IPPROTO_TCP_NUM ? 16 : 6;
  put16(seg + at, 0);
  uint8_t pseudo[12];
  put32(pseudo, SRC_IP);
  put32(pseudo + 4, DST_IP);
  pseudo[8] = 0;
  pseudo[9] = proto;
  put16(pseudo + 10, (uint16_t)len);
  uint32_t sum = csum_add(pseudo, sizeof pseudo, 0);
  sum = csum_add(seg, len, sum);
  uint16_t c = (uint16_t)~csum_fold(sum);
  put16(seg + at, c);
}

/* An Ethernet/IPv4/UDP frame 5000 -> 6000 with payload_len bytes 'A'. */
static size_t mk_udp(uint8_t *f, unsigned ihl, size_t payload_len)
{
  size_t seg_len = 8 + payload_len;
  size_t off = mk_ip(f, ihl, IPPROTO_UDP_NUM, seg_len);
  uint8_t *u = f + off;
  put16(u, 5000);
  put16(u + 2, 6000);
  put16(u + 4, (uint16_t)seg_len);
  memset(u + 8, 'A', payload_len);
  fix_l4_cksum(u, seg_len, IPPROTO_UDP_NUM);
  return off + seg_len;
}

/* An Ethernet/IPv4/TCP frame 5000 -> 80 with payload_len bytes 'B'. */
static size_t mk_tcp(uint8_t *f, unsigned ihl, uint8_t flags,
                     size_t payload_len)
{
  size_t seg_len = 20 + payload_len;
  size_t off = mk_ip(f, ihl, IPPROTO_TCP_NUM, seg_len);
  uint8_t *t = f + off;
  memset(t, 0, 20);
  put16(t, 5000);
  put16(t + 2, 80);
  put32(t + 4, 1);
  put32(t + 8, 0);
  t[12] = 0x50;
  t[13] = flags;
  put16(t + 14, 1024);
  memset(t + 20, 'B', payload_len);
  fix_l4_cksum(t, seg_len, IPPROTO_TCP_NUM);
  return off + seg_len;
}

/* Decode a frame, returning the description in a static buffer. */
static char desc[DESC_MAX];
static flow_key key;
static const char *dec(const uint8_t *f, size_t caplen, size_t origlen)
{
  memset(&key, 0, sizeof key);
  decode_frame(f, (uint32_t)caplen, (uint32_t)origlen, desc, sizeof desc,
               &key);
  return desc;
}

/* A small in-memory pcap writer, in either byte order. */
typedef struct
{
  uint8_t buf[4096];
  size_t len;
  bool be;
} pcap_buf;

static void pb_u32(pcap_buf *b, uint32_t v)
{
  if (b->be)
    put32(b->buf + b->len, v);
  else
    put32le(b->buf + b->len, v);
  b->len += 4;
}

static void pb_u16(pcap_buf *b, uint16_t v)
{
  if (b->be)
    put16(b->buf + b->len, v);
  else
    put16le(b->buf + b->len, v);
  b->len += 2;
}

static void pb_init(pcap_buf *b, bool be)
{
  b->len = 0;
  b->be = be;
  pb_u32(b, PCAP_MAGIC);
  pb_u16(b, 2);
  pb_u16(b, 4);
  pb_u32(b, 0);
  pb_u32(b, 0);
  pb_u32(b, 65535);
  pb_u32(b, 1);
}

static void pb_rec(pcap_buf *b, uint32_t sec, uint32_t usec,
                   const uint8_t *f, uint32_t caplen, uint32_t origlen)
{
  pb_u32(b, sec);
  pb_u32(b, usec);
  pb_u32(b, caplen);
  pb_u32(b, origlen);
  memcpy(b->buf + b->len, f, caplen);
  b->len += caplen;
}

/* Run process_capture into tmpfiles and read back what it wrote. */
static char out_text[8192];
static char err_text[1024];
static int run(const uint8_t *buf, size_t len, bool summary_only)
{
  FILE *out = tmpfile();
  FILE *err = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  TEST_ASSERT_NOT_NULL(err);
  int rc = process_capture(buf, len, summary_only, out, err);
  rewind(out);
  rewind(err);
  size_t n = fread(out_text, 1, sizeof out_text - 1, out);
  out_text[n] = '\0';
  n = fread(err_text, 1, sizeof err_text - 1, err);
  err_text[n] = '\0';
  fclose(out);
  fclose(err);
  return rc;
}

/* Read a whole file into a malloc'd buffer (for the sample captures). */
static uint8_t *slurp(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  if (f == NULL)
    return NULL;
  fseek(f, 0, SEEK_END);
  long sz = ftell(f);
  rewind(f);
  uint8_t *b = malloc((size_t)sz + 1);
  *len = fread(b, 1, (size_t)sz, f);
  b[*len] = 0;
  fclose(f);
  return b;
}

/* ================================================================== */
/* Byte readers                                                        */
/* ================================================================== */

void test_byte_readers(void)
{
  const uint8_t b[] = {0xa1, 0xb2, 0xc3, 0xd4};
  TEST_ASSERT_EQUAL_HEX32(0xa1b2c3d4, rd32be(b));
  TEST_ASSERT_EQUAL_HEX32(0xd4c3b2a1, rd32le(b));
  TEST_ASSERT_EQUAL_HEX16(0xa1b2, rd16be(b));
  TEST_ASSERT_EQUAL_HEX16(0xb2a1, rd16le(b));
}

/* ================================================================== */
/* Layer 1: pcap reader                                                */
/* ================================================================== */

static void check_two_records(bool be)
{
  uint8_t f1[] = {1, 2, 3, 4, 5};
  uint8_t f2[] = {9, 8};
  pcap_buf b;
  pb_init(&b, be);
  pb_rec(&b, 100, 250, f1, sizeof f1, 60);
  pb_rec(&b, 101, 7, f2, sizeof f2, 2);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL(be, r.big_endian);
  TEST_ASSERT_EQUAL_UINT16(2, r.major);
  TEST_ASSERT_EQUAL_UINT16(4, r.minor);
  TEST_ASSERT_EQUAL_UINT32(65535, r.snaplen);
  TEST_ASSERT_EQUAL_UINT32(1, r.linktype);

  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(100, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(250, rec.ts_usec);
  TEST_ASSERT_EQUAL_UINT32(5, rec.caplen);
  TEST_ASSERT_EQUAL_UINT32(60, rec.origlen);
  TEST_ASSERT_EQUAL_MEMORY(f1, rec.data, sizeof f1);

  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(101, rec.ts_sec);
  TEST_ASSERT_EQUAL_UINT32(7, rec.ts_usec);
  TEST_ASSERT_EQUAL_MEMORY(f2, rec.data, sizeof f2);
  TEST_ASSERT_EQUAL_UINT32(2, r.frame);

  TEST_ASSERT_EQUAL_INT(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_little_endian(void) { check_two_records(false); }
void test_pcap_big_endian(void) { check_two_records(true); }

void test_pcap_empty_capture(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_END, pcap_next(&r, &rec));
}

void test_pcap_cut_in_file_header(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 7));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 23));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_SHORT_HEADER, pcap_open(&r, b.buf, 0));
}

void test_pcap_pcapng(void)
{
  const uint8_t ng[28] = {0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0, 0, 0,
                          0x4d, 0x3c, 0x2b, 0x1a};
  pcap_reader r;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_PCAPNG, pcap_open(&r, ng, sizeof ng));
}

void test_pcap_bad_magic_version_linktype(void)
{
  pcap_buf b;
  pcap_reader r;

  pb_init(&b, false);
  b.buf[0] = 0xd5;
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_MAGIC, pcap_open(&r, b.buf, b.len));

  pb_init(&b, true);
  b.buf[5] = 3; /* big endian major version 3 */
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_VERSION, pcap_open(&r, b.buf, b.len));

  pb_init(&b, false);
  b.buf[20] = 105; /* 802.11 */
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_LINKTYPE, pcap_open(&r, b.buf, b.len));
}

void test_pcap_cut_in_record_header(void)
{
  uint8_t f[4] = {0};
  pcap_buf b;
  pb_init(&b, false);
  pb_rec(&b, 1, 0, f, sizeof f, sizeof f);
  pb_rec(&b, 2, 0, f, sizeof f, sizeof f);
  size_t cut = 24 + 16 + 4 + 10; /* 10 bytes into the 2nd record header */

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, cut));
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_HEADER, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(2, r.frame);
}

void test_pcap_cut_in_record_data(void)
{
  uint8_t f[40] = {0};
  pcap_buf b;
  pb_init(&b, true);
  pb_rec(&b, 1, 0, f, sizeof f, sizeof f);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len - 1));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
  TEST_ASSERT_EQUAL_UINT32(1, r.frame);
}

void test_pcap_caplen_more_than_origlen(void)
{
  uint8_t f[20] = {0};
  pcap_buf b;
  pb_init(&b, false);
  pb_rec(&b, 1, 0, f, sizeof f, 19);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_CAPLEN, pcap_next(&r, &rec));
}

void test_pcap_huge_caplen_does_not_overflow(void)
{
  pcap_buf b;
  pb_init(&b, false);
  pb_u32(&b, 0);
  pb_u32(&b, 0);
  pb_u32(&b, 0xffffffffu);
  pb_u32(&b, 0xffffffffu);

  pcap_reader r;
  pcap_record rec;
  TEST_ASSERT_EQUAL_INT(PCAP_OK, pcap_open(&r, b.buf, b.len));
  TEST_ASSERT_EQUAL_INT(PCAP_ERR_RECORD_DATA, pcap_next(&r, &rec));
}

void test_pcap_strerror(void)
{
  for (int s = PCAP_OK; s <= PCAP_ERR_CAPLEN; s++)
  {
    const char *m = pcap_strerror((pcap_status)s);
    TEST_ASSERT_NOT_NULL(m);
    TEST_ASSERT_TRUE(strlen(m) > 0);
  }
  TEST_ASSERT_NOT_NULL(strstr(pcap_strerror(PCAP_ERR_PCAPNG), "pcapng"));
  TEST_ASSERT_EQUAL_STRING("unknown error", pcap_strerror((pcap_status)99));
}

/* ================================================================== */
/* Layer 2: header parsers                                             */
/* ================================================================== */

void test_parse_eth(void)
{
  uint8_t f[14] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 0x08, 0x06};
  eth_hdr h;
  TEST_ASSERT_EQUAL_INT(HDR_OK, parse_eth(f, sizeof f, &h));
  TEST_ASSERT_EQUAL_HEX16(0x0806, h.type);
  TEST_ASSERT_EQUAL_UINT8(1, h.dst[0]);
  TEST_ASSERT_EQUAL_UINT8(7, h.src[0]);
  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_eth(f, 13, &h));
}

static void mk_arp_body(uint8_t *a, uint16_t op)
{
  memset(a, 0, 28);
  put16(a, 1);
  put16(a + 2, 0x0800);
  a[4] = 6;
  a[5] = 4;
  put16(a + 6, op);
  const uint8_t mac[] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  memcpy(a + 8, mac, 6);
  put32(a + 14, 0x44550201); /* 68.85.2.1 */
  put32(a + 24, 0x44550265); /* 68.85.2.101 */
}

void test_parse_arp(void)
{
  uint8_t a[28];
  arp_hdr h;
  mk_arp_body(a, 2);
  TEST_ASSERT_EQUAL_INT(HDR_OK, parse_arp(a, sizeof a, &h));
  TEST_ASSERT_EQUAL_UINT16(2, h.op);
  TEST_ASSERT_EQUAL_HEX32(0x44550201, h.spa);
  TEST_ASSERT_EQUAL_HEX32(0x44550265, h.tpa);
  TEST_ASSERT_EQUAL_UINT8(0x6f, h.sha[5]);
  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_arp(a, 27, &h));

  a[1] = 6; /* hardware type IEEE 802 */
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_arp(a, sizeof a, &h));
  mk_arp_body(a, 1);
  a[2] = 0x86; a[3] = 0xdd;
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_arp(a, sizeof a, &h));
  mk_arp_body(a, 1);
  a[4] = 8;
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_arp(a, sizeof a, &h));
  mk_arp_body(a, 1);
  a[5] = 16;
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_arp(a, sizeof a, &h));
}

void test_parse_ipv4(void)
{
  uint8_t f[64];
  ipv4_hdr h;
  mk_ip(f, 5, 17, 8);
  uint8_t *ip = f + 14;
  ip[6] = 0x40; /* DF */
  TEST_ASSERT_EQUAL_INT(HDR_OK, parse_ipv4(ip, 28, false, &h));
  TEST_ASSERT_EQUAL_UINT8(4, h.version);
  TEST_ASSERT_EQUAL_UINT8(20, h.hdr_len);
  TEST_ASSERT_EQUAL_UINT16(28, h.total_len);
  TEST_ASSERT_TRUE(h.dont_frag);
  TEST_ASSERT_FALSE(h.more_frags);
  TEST_ASSERT_EQUAL_UINT8(17, h.proto);
  TEST_ASSERT_EQUAL_HEX32(SRC_IP, h.src);
  TEST_ASSERT_EQUAL_HEX32(DST_IP, h.dst);

  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_ipv4(ip, 19, false, &h));
  /* total length past the bytes we have */
  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_ipv4(ip, 27, false, &h));
  TEST_ASSERT_EQUAL_INT(HDR_OK, parse_ipv4(ip, 27, true, &h));

  ip[0] = 0x65; /* version 6 */
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_ipv4(ip, 28, false, &h));
  ip[0] = 0x44; /* IHL 4 */
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_ipv4(ip, 28, false, &h));
  ip[0] = 0x48; /* IHL 8 = 32 bytes, past 28 */
  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_ipv4(ip, 28, false, &h));
  ip[0] = 0x45;
  put16(ip + 2, 19); /* total shorter than header */
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_ipv4(ip, 28, false, &h));
}

void test_parse_ipv4_with_options(void)
{
  uint8_t f[64];
  size_t off = mk_ip(f, 7, 6, 0);
  ipv4_hdr h;
  TEST_ASSERT_EQUAL_size_t(14 + 28, off);
  TEST_ASSERT_EQUAL_INT(HDR_OK, parse_ipv4(f + 14, 28, false, &h));
  TEST_ASSERT_EQUAL_UINT8(28, h.hdr_len);
  TEST_ASSERT_EQUAL_UINT16(0, inet_checksum(f + 14, 28));
}

void test_parse_tcp(void)
{
  uint8_t f[80];
  size_t off = mk_tcp(f, 5, 0x12, 0);
  tcp_hdr h;
  uint8_t *t = f + off - 20;
  TEST_ASSERT_EQUAL_INT(HDR_OK, parse_tcp(t, 20, &h));
  TEST_ASSERT_EQUAL_UINT16(5000, h.sport);
  TEST_ASSERT_EQUAL_UINT16(80, h.dport);
  TEST_ASSERT_EQUAL_UINT32(1, h.seq);
  TEST_ASSERT_EQUAL_UINT8(20, h.hdr_len);
  TEST_ASSERT_EQUAL_HEX8(0x12, h.flags);
  TEST_ASSERT_EQUAL_UINT16(1024, h.win);

  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_tcp(t, 19, &h));
  t[12] = 0x40;
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_tcp(t, 20, &h));
  t[12] = 0x60; /* 24 byte header in 20 bytes */
  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_tcp(t, 20, &h));
}

void test_parse_udp(void)
{
  uint8_t f[80];
  size_t end = mk_udp(f, 5, 4);
  uint8_t *u = f + end - 12;
  udp_hdr h;
  TEST_ASSERT_EQUAL_INT(HDR_OK, parse_udp(u, 12, 12, &h));
  TEST_ASSERT_EQUAL_UINT16(5000, h.sport);
  TEST_ASSERT_EQUAL_UINT16(6000, h.dport);
  TEST_ASSERT_EQUAL_UINT16(12, h.len);

  TEST_ASSERT_EQUAL_INT(HDR_SHORT, parse_udp(u, 7, 12, &h));
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_udp(u, 12, 11, &h));
  put16(u + 4, 7);
  TEST_ASSERT_EQUAL_INT(HDR_ILLEGAL, parse_udp(u, 12, 12, &h));
}

/* ================================================================== */
/* Layer 2: checksum                                                   */
/* ================================================================== */

void test_checksum_rfc1071_example(void)
{
  /* RFC 1071 section 3: sum is 0xddf2, checksum 0x220d. */
  const uint8_t b[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
  TEST_ASSERT_EQUAL_HEX16(0xddf2, csum_fold(csum_add(b, sizeof b, 0)));
  TEST_ASSERT_EQUAL_HEX16(0x220d, inet_checksum(b, sizeof b));
}

void test_checksum_odd_length(void)
{
  const uint8_t b[] = {0x01, 0x02, 0x03};
  /* 0x0102 + 0x0300 */
  TEST_ASSERT_EQUAL_HEX16(0x0402, csum_fold(csum_add(b, 3, 0)));
  TEST_ASSERT_EQUAL_HEX16(0xfbfd, inet_checksum(b, 3));
  TEST_ASSERT_EQUAL_HEX16(0xffff, inet_checksum(b, 0));
}

void test_checksum_multiple_carries(void)
{
  /* 0xffff * 3 + 0x0003 = 0x30000: carries three times into 0x0003. */
  const uint8_t b[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x03};
  TEST_ASSERT_EQUAL_HEX16(0x0003, csum_fold(csum_add(b, sizeof b, 0)));
  TEST_ASSERT_EQUAL_HEX16(0xfffc, inet_checksum(b, sizeof b));
  /* A fold that itself carries: 0xffff + 0xffff = 0x1fffe -> 0xffff. */
  TEST_ASSERT_EQUAL_HEX16(0xffff, csum_fold(0xffffffffu));
  TEST_ASSERT_EQUAL_HEX16(0x0002, csum_fold(0x0002ffffu));
}

void test_transport_cksum_ok(void)
{
  uint8_t f[80];
  size_t end = mk_udp(f, 5, 3); /* odd length segment: 11 bytes */
  uint8_t *u = f + end - 11;
  TEST_ASSERT_TRUE(transport_cksum_ok(SRC_IP, DST_IP, 17, u, 11));
  TEST_ASSERT_FALSE(transport_cksum_ok(SRC_IP, DST_IP + 1, 17, u, 11));
  u[10] ^= 1;
  TEST_ASSERT_FALSE(transport_cksum_ok(SRC_IP, DST_IP, 17, u, 11));
  TEST_ASSERT_FALSE(transport_cksum_ok(SRC_IP, DST_IP, 17, u, 70000));
}

/* ================================================================== */
/* Layer 2: formatting                                                 */
/* ================================================================== */

void test_format_ipv4(void)
{
  char b[IP_STR_LEN];
  format_ipv4(0x40e9a969, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("64.233.169.105", b);
  format_ipv4(0xffffffffu, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("255.255.255.255", b);
  format_ipv4(0, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("0.0.0.0", b);
  char small[4];
  format_ipv4(0x0a000001, small, sizeof small);
  TEST_ASSERT_EQUAL_STRING("10.", small);
}

void test_format_mac(void)
{
  const uint8_t m[] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0xAF};
  char b[MAC_STR_LEN];
  format_mac(m, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("00:22:5f:4d:5e:af", b);
}

void test_format_tcp_flags(void)
{
  char b[FLAGS_STR_LEN];
  format_tcp_flags(0x00, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("none", b);
  format_tcp_flags(0x02, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("S", b);
  format_tcp_flags(0x12, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("S.", b);
  format_tcp_flags(0x10, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING(".", b);
  format_tcp_flags(0x18, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("P.", b);
  format_tcp_flags(0xff, b, sizeof b);
  TEST_ASSERT_EQUAL_STRING("FSRPUEW.", b);
  char small[3];
  format_tcp_flags(0xff, small, sizeof small);
  TEST_ASSERT_EQUAL_STRING("FS", small);
}

/* ================================================================== */
/* Layer 3: decode_frame, one byte array per case                      */
/* ================================================================== */

void test_decode_malformed_ethernet(void)
{
  const uint8_t f[13] = {0};
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", dec(f, sizeof f, sizeof f));
}

void test_decode_other_ethertype(void)
{
  uint8_t f[60] = {0};
  put16(f + 12, 0x86dd);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", dec(f, 60, 60));
  put16(f + 12, 0x0026);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x0026", dec(f, 60, 60));
}

void test_decode_arp(void)
{
  uint8_t f[60] = {0};
  put16(f + 12, ETHERTYPE_ARP);
  mk_arp_body(f + 14, 1);
  TEST_ASSERT_EQUAL_STRING("ARP request who-has 68.85.2.101 tell 68.85.2.1",
                           dec(f, 42, 42));
  mk_arp_body(f + 14, 2);
  TEST_ASSERT_EQUAL_STRING("ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f",
                           dec(f, 60, 60));
  mk_arp_body(f + 14, 3);
  TEST_ASSERT_EQUAL_STRING("ARP op=3", dec(f, 60, 60));
}

void test_decode_malformed_arp_short(void)
{
  uint8_t f[60] = {0};
  put16(f + 12, ETHERTYPE_ARP);
  mk_arp_body(f + 14, 1); /* only 27 of its 28 bytes are captured */
  TEST_ASSERT_EQUAL_STRING("malformed ARP", dec(f, 41, 41));
}

void test_decode_malformed_arp_not_ipv4_ethernet(void)
{
  uint8_t f[60] = {0};
  put16(f + 12, ETHERTYPE_ARP);
  mk_arp_body(f + 14, 1);
  f[14 + 5] = 6;
  TEST_ASSERT_EQUAL_STRING("malformed ARP", dec(f, 60, 60));
}

void test_decode_malformed_ipv4_short(void)
{
  uint8_t f[33] = {0};
  put16(f + 12, ETHERTYPE_IPV4);
  f[14] = 0x45;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(f, 33, 33));
}

void test_decode_malformed_ipv4_version(void)
{
  uint8_t f[60] = {0};
  mk_udp(f, 5, 0);
  f[14] = 0x65;
  fix_ip_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(f, 60, 60));
}

void test_decode_malformed_ipv4_ihl_under_5(void)
{
  uint8_t f[60] = {0};
  mk_udp(f, 5, 0);
  f[14] = 0x44;
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(f, 60, 60));
}

void test_decode_malformed_ipv4_ihl_past_capture(void)
{
  uint8_t f[50] = {0};
  mk_ip(f, 5, 17, 0);
  f[14] = 0x4f; /* 60 byte header, only 36 bytes captured */
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(f, 50, 50));
}

void test_decode_malformed_ipv4_total_under_header(void)
{
  uint8_t f[60] = {0};
  mk_udp(f, 5, 0);
  put16(f + 14 + 2, 16);
  fix_ip_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(f, 60, 60));
}

void test_decode_malformed_ipv4_total_past_capture(void)
{
  uint8_t f[100] = {0};
  mk_udp(f, 5, 40); /* total length 68, frame 82 bytes */
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(f, 60, 60));
}

void test_decode_ipv4_bad_header_cksum(void)
{
  uint8_t f[60] = {0};
  mk_udp(f, 5, 0);
  f[14 + 10] ^= 0x55;
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum",
                           dec(f, 60, 60));
  TEST_ASSERT_EQUAL_UINT8(0, key.proto);
}

void test_decode_ipv4_fragment_more_frags(void)
{
  uint8_t f[60] = {0};
  mk_udp(f, 5, 0);
  f[14 + 6] = 0x20;
  fix_ip_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment",
                           dec(f, 60, 60));
}

void test_decode_ipv4_fragment_offset(void)
{
  uint8_t f[60] = {0};
  mk_udp(f, 5, 0);
  put16(f + 14 + 6, 0x00b9);
  fix_ip_cksum(f + 14);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment",
                           dec(f, 60, 60));
}

void test_decode_ipv4_other_proto(void)
{
  uint8_t f[60] = {0};
  mk_ip(f, 5, 47, 4);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=47", dec(f, 60, 60));
  mk_ip(f, 5, 1, 8);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=1", dec(f, 60, 60));
}

void test_decode_malformed_tcp_short(void)
{
  uint8_t f[60] = {0};
  mk_ip(f, 5, 6, 19);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec(f, 60, 60));
}

void test_decode_malformed_tcp_offset_under_5(void)
{
  uint8_t f[60] = {0};
  size_t end = mk_tcp(f, 5, 0x02, 0);
  f[end - 20 + 12] = 0x40;
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec(f, 60, 60));
}

void test_decode_malformed_tcp_header_past_capture(void)
{
  uint8_t f[60] = {0};
  size_t end = mk_tcp(f, 5, 0x02, 0);
  f[end - 20 + 12] = 0x80; /* 32 byte header in a 20 byte segment */
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec(f, 60, 60));
}

void test_decode_malformed_udp_short(void)
{
  uint8_t f[60] = {0};
  mk_ip(f, 5, 17, 7);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", dec(f, 60, 60));
}

void test_decode_malformed_udp_len_under_8(void)
{
  uint8_t f[60] = {0};
  size_t end = mk_udp(f, 5, 0);
  put16(f + end - 8 + 4, 4);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", dec(f, 60, 60));
}

void test_decode_malformed_udp_len_past_ip_payload(void)
{
  uint8_t f[60] = {0};
  size_t end = mk_udp(f, 5, 2);
  put16(f + end - 10 + 4, 11);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", dec(f, 60, 60));
}

void test_decode_udp_ok_and_bad_and_none(void)
{
  uint8_t f[80] = {0};
  size_t end = mk_udp(f, 5, 5);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=ok",
                           dec(f, end, end));
  TEST_ASSERT_EQUAL_UINT8(17, key.proto);
  TEST_ASSERT_EQUAL_HEX32(SRC_IP, key.src_ip);
  TEST_ASSERT_EQUAL_UINT16(6000, key.dst_port);

  f[end - 1] ^= 0xff;
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=bad",
                           dec(f, end, end));
  put16(f + end - 13 + 6, 0);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=5 cksum=none",
                           dec(f, end, end));
}

void test_decode_tcp_ok_and_bad(void)
{
  uint8_t f[80] = {0};
  size_t end = mk_tcp(f, 5, 0x18, 7);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=0 "
                           "win=1024 len=7 cksum=ok",
                           dec(f, end, end));
  TEST_ASSERT_EQUAL_UINT8(6, key.proto);
  f[end - 1] ^= 1;
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=0 "
                           "win=1024 len=7 cksum=bad",
                           dec(f, end, end));
}

void test_decode_ipv4_options_moves_transport(void)
{
  uint8_t f[80] = {0};
  size_t end = mk_tcp(f, 8, 0x02, 0); /* 32 byte IPv4 header */
  TEST_ASSERT_EQUAL_size_t(14 + 32 + 20, end);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [S] seq=1 ack=0 "
                           "win=1024 len=0 cksum=ok",
                           dec(f, end, end));
  end = mk_udp(f, 6, 1);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=1 cksum=ok",
                           dec(f, end, end));
}

void test_decode_ethernet_padding_ignored(void)
{
  uint8_t f[60];
  memset(f, 0xee, sizeof f); /* junk padding */
  size_t end = mk_tcp(f, 5, 0x10, 0);
  TEST_ASSERT_EQUAL_size_t(54, end);
  /* 6 bytes of padding must not count as payload nor enter the checksum. */
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [.] seq=1 ack=0 "
                           "win=1024 len=0 cksum=ok",
                           dec(f, 60, 60));
  end = mk_udp(f, 5, 1);
  memset(f + end, 0xee, 60 - end);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=1 cksum=ok",
                           dec(f, 60, 60));
}

void test_decode_snaplen_partial(void)
{
  uint8_t f[300] = {0};
  size_t end = mk_tcp(f, 5, 0x18, 200);
  TEST_ASSERT_EQUAL_STRING("TCP 10.0.0.1:5000 > 10.0.0.2:80 [P.] seq=1 ack=0 "
                           "win=1024 len=200 cksum=partial",
                           dec(f, 96, end));
  /* The same cut without a longer original length is malformed. */
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", dec(f, 96, 96));

  end = mk_udp(f, 5, 200);
  TEST_ASSERT_EQUAL_STRING(
      "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=200 cksum=partial",
      dec(f, 96, end));
  put16(f + 14 + 20 + 6, 0);
  TEST_ASSERT_EQUAL_STRING(
      "UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=200 cksum=none",
      dec(f, 96, end));
  /* Snaplen that cuts inside the TCP header is still malformed TCP. */
  mk_tcp(f, 5, 0x18, 200);
  TEST_ASSERT_EQUAL_STRING("malformed TCP", dec(f, 40, end));
}

/* ================================================================== */
/* Layer 3: flow table                                                 */
/* ================================================================== */

void test_flow_table_both_directions(void)
{
  flow_table t = {0};
  flow_key ab = {17, SRC_IP, DST_IP, 5000, 53};
  flow_key ba = {17, DST_IP, SRC_IP, 53, 5000};
  flow_key tcp = {6, SRC_IP, DST_IP, 5000, 53};
  flow_key other = {17, SRC_IP, DST_IP, 5001, 53};
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &ab, 74));
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &ba, 90));
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &tcp, 60));
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &other, 10));
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &ba, 1));
  TEST_ASSERT_EQUAL_size_t(3, t.count);
  TEST_ASSERT_EQUAL_UINT64(3, t.items[0].packets);
  TEST_ASSERT_EQUAL_UINT64(165, t.items[0].bytes);
  /* Side A is the source of the first packet. */
  TEST_ASSERT_EQUAL_HEX32(SRC_IP, t.items[0].key.src_ip);
  TEST_ASSERT_EQUAL_UINT16(5000, t.items[0].key.src_port);

  FILE *out = tmpfile();
  TEST_ASSERT_NOT_NULL(out);
  flow_table_print(&t, out);
  rewind(out);
  char buf[512];
  size_t n = fread(buf, 1, sizeof buf - 1, out);
  buf[n] = '\0';
  fclose(out);
  TEST_ASSERT_EQUAL_STRING(
      "UDP 10.0.0.1:5000 <> 10.0.0.2:53 packets=3 bytes=165\n"
      "TCP 10.0.0.1:5000 <> 10.0.0.2:53 packets=1 bytes=60\n"
      "UDP 10.0.0.1:5001 <> 10.0.0.2:53 packets=1 bytes=10\n",
      buf);

  flow_table_free(&t);
  TEST_ASSERT_NULL(t.items);
  TEST_ASSERT_EQUAL_size_t(0, t.count);
}

void test_flow_table_grows(void)
{
  flow_table t = {0};
  for (uint16_t i = 0; i < 20; i++)
  {
    flow_key k = {6, SRC_IP, DST_IP, (uint16_t)(1000 + i), 80};
    TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &k, 60));
  }
  TEST_ASSERT_EQUAL_size_t(20, t.count);
  TEST_ASSERT_EQUAL_UINT16(1019, t.items[19].key.src_port);
  flow_table_free(&t);
}

/* ================================================================== */
/* Layer 3: process_capture                                            */
/* ================================================================== */

static void build_small_capture(pcap_buf *b, bool be)
{
  uint8_t f[80];
  pb_init(b, be);
  size_t n = mk_udp(f, 5, 4);
  pb_rec(b, 1000, 999999, f, (uint32_t)n, (uint32_t)n);
  memset(f, 0, sizeof f);
  put16(f + 12, ETHERTYPE_ARP);
  mk_arp_body(f + 14, 1);
  pb_rec(b, 1001, 500, f, 60, 60);
  /* reply direction of the UDP flow */
  n = mk_udp(f, 5, 0);
  put32(f + 14 + 12, DST_IP);
  put32(f + 14 + 16, SRC_IP);
  fix_ip_cksum(f + 14);
  put16(f + 34, 6000);
  put16(f + 36, 5000);
  fix_l4_cksum(f + 34, 8, IPPROTO_UDP_NUM); /* swapped addresses: same sum */
  pb_rec(b, 1002, 0, f, 60, 60);
}

static const char *small_expected =
    "1 0.000000 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=4 cksum=ok\n"
    "2 0.000501 ARP request who-has 68.85.2.101 tell 68.85.2.1\n"
    "3 1.000001 UDP 10.0.0.2:6000 > 10.0.0.1:5000 len=0 cksum=ok\n"
    "\n"
    "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=2 bytes=106\n";

void test_process_capture_both_byte_orders(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(b.buf, b.len, false));
  TEST_ASSERT_EQUAL_STRING(small_expected, out_text);
  TEST_ASSERT_EQUAL_STRING("", err_text);

  build_small_capture(&b, true);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(b.buf, b.len, false));
  TEST_ASSERT_EQUAL_STRING(small_expected, out_text);
}

void test_process_capture_summary_only(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(b.buf, b.len, true));
  TEST_ASSERT_EQUAL_STRING(
      "UDP 10.0.0.1:5000 <> 10.0.0.2:6000 packets=2 bytes=106\n", out_text);
}

void test_process_capture_empty(void)
{
  pcap_buf b;
  pb_init(&b, false);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(b.buf, b.len, false));
  TEST_ASSERT_EQUAL_STRING("\n", out_text);
}

void test_process_capture_truncated(void)
{
  pcap_buf b;
  build_small_capture(&b, false);
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, run(b.buf, b.len - 5, false));
  /* frames before the problem, no blank line, no summary */
  TEST_ASSERT_EQUAL_STRING(
      "1 0.000000 UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=4 cksum=ok\n"
      "2 0.000501 ARP request who-has 68.85.2.101 tell 68.85.2.1\n",
      out_text);
  TEST_ASSERT_NOT_NULL(strstr(err_text, "frame 3"));
  TEST_ASSERT_NOT_NULL(strstr(err_text, "record data"));
}

void test_process_capture_bad_file_header(void)
{
  pcap_buf b;
  pb_init(&b, false);
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, run(b.buf, 7, false));
  TEST_ASSERT_EQUAL_STRING("", out_text);
  TEST_ASSERT_NOT_NULL(strstr(err_text, "24 byte"));

  const uint8_t ng[32] = {0x0a, 0x0d, 0x0d, 0x0a};
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, run(ng, sizeof ng, false));
  TEST_ASSERT_NOT_NULL(strstr(err_text, "pcapng"));
}

void test_process_capture_negative_time(void)
{
  uint8_t f[14] = {0};
  pcap_buf b;
  pb_init(&b, false);
  pb_rec(&b, 10, 500000, f, 14, 14);
  pb_rec(&b, 9, 750000, f, 14, 14);
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(b.buf, b.len, false));
  TEST_ASSERT_EQUAL_STRING("1 0.000000 Ethernet type=0x0000\n"
                           "2 -0.750000 Ethernet type=0x0000\n\n",
                           out_text);
}

/* The sample captures, when they are present at the repository root. */
void test_sample_malformed_matches_expected(void)
{
  size_t plen = 0, tlen = 0;
  uint8_t *pcap = slurp("p4-captures/malformed.pcap", &plen);
  uint8_t *txt = slurp("p4-captures/malformed.txt", &tlen);
  if (pcap == NULL || txt == NULL)
  {
    free(pcap);
    free(txt);
    TEST_IGNORE_MESSAGE("p4-captures not found");
  }
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(pcap, plen, false));
  TEST_ASSERT_EQUAL_STRING((const char *)txt, out_text);
  free(pcap);
  free(txt);
}

void test_sample_byte_orders_agree(void)
{
  size_t llen = 0, blen = 0;
  uint8_t *le = slurp("p4-captures/day-in-the-life.pcap", &llen);
  uint8_t *be = slurp("p4-captures/day-in-the-life-be.pcap", &blen);
  if (le == NULL || be == NULL)
  {
    free(le);
    free(be);
    TEST_IGNORE_MESSAGE("p4-captures not found");
  }
  static char first[8192];
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(le, llen, false));
  strcpy(first, out_text);
  TEST_ASSERT_NOT_NULL(strstr(first, "TCP 68.85.2.101:49152 <> "
                                     "64.233.169.105:80 packets=13 "
                                     "bytes=4403\n"));
  TEST_ASSERT_EQUAL_INT(EXIT_OK, run(be, blen, false));
  TEST_ASSERT_EQUAL_STRING(first, out_text);
  free(le);
  free(be);
}

int main(void)
{
  UNITY_BEGIN();
  RUN_TEST(test_byte_readers);

  RUN_TEST(test_pcap_little_endian);
  RUN_TEST(test_pcap_big_endian);
  RUN_TEST(test_pcap_empty_capture);
  RUN_TEST(test_pcap_cut_in_file_header);
  RUN_TEST(test_pcap_pcapng);
  RUN_TEST(test_pcap_bad_magic_version_linktype);
  RUN_TEST(test_pcap_cut_in_record_header);
  RUN_TEST(test_pcap_cut_in_record_data);
  RUN_TEST(test_pcap_caplen_more_than_origlen);
  RUN_TEST(test_pcap_huge_caplen_does_not_overflow);
  RUN_TEST(test_pcap_strerror);

  RUN_TEST(test_parse_eth);
  RUN_TEST(test_parse_arp);
  RUN_TEST(test_parse_ipv4);
  RUN_TEST(test_parse_ipv4_with_options);
  RUN_TEST(test_parse_tcp);
  RUN_TEST(test_parse_udp);

  RUN_TEST(test_checksum_rfc1071_example);
  RUN_TEST(test_checksum_odd_length);
  RUN_TEST(test_checksum_multiple_carries);
  RUN_TEST(test_transport_cksum_ok);

  RUN_TEST(test_format_ipv4);
  RUN_TEST(test_format_mac);
  RUN_TEST(test_format_tcp_flags);

  RUN_TEST(test_decode_malformed_ethernet);
  RUN_TEST(test_decode_other_ethertype);
  RUN_TEST(test_decode_arp);
  RUN_TEST(test_decode_malformed_arp_short);
  RUN_TEST(test_decode_malformed_arp_not_ipv4_ethernet);
  RUN_TEST(test_decode_malformed_ipv4_short);
  RUN_TEST(test_decode_malformed_ipv4_version);
  RUN_TEST(test_decode_malformed_ipv4_ihl_under_5);
  RUN_TEST(test_decode_malformed_ipv4_ihl_past_capture);
  RUN_TEST(test_decode_malformed_ipv4_total_under_header);
  RUN_TEST(test_decode_malformed_ipv4_total_past_capture);
  RUN_TEST(test_decode_ipv4_bad_header_cksum);
  RUN_TEST(test_decode_ipv4_fragment_more_frags);
  RUN_TEST(test_decode_ipv4_fragment_offset);
  RUN_TEST(test_decode_ipv4_other_proto);
  RUN_TEST(test_decode_malformed_tcp_short);
  RUN_TEST(test_decode_malformed_tcp_offset_under_5);
  RUN_TEST(test_decode_malformed_tcp_header_past_capture);
  RUN_TEST(test_decode_malformed_udp_short);
  RUN_TEST(test_decode_malformed_udp_len_under_8);
  RUN_TEST(test_decode_malformed_udp_len_past_ip_payload);
  RUN_TEST(test_decode_udp_ok_and_bad_and_none);
  RUN_TEST(test_decode_tcp_ok_and_bad);
  RUN_TEST(test_decode_ipv4_options_moves_transport);
  RUN_TEST(test_decode_ethernet_padding_ignored);
  RUN_TEST(test_decode_snaplen_partial);

  RUN_TEST(test_flow_table_both_directions);
  RUN_TEST(test_flow_table_grows);

  RUN_TEST(test_process_capture_both_byte_orders);
  RUN_TEST(test_process_capture_summary_only);
  RUN_TEST(test_process_capture_empty);
  RUN_TEST(test_process_capture_truncated);
  RUN_TEST(test_process_capture_bad_file_header);
  RUN_TEST(test_process_capture_negative_time);
  RUN_TEST(test_sample_malformed_matches_expected);
  RUN_TEST(test_sample_byte_orders_agree);
  return UNITY_END();
}

```

## Scripts Files
Report generated on 12/07/2026 at 04:08:35


---

## End of Report

SHA-256 Hash of the report: 572a900458cc4efbb3ee548d1a556f84b203326db71eb14e535d7e57e1836f1e

Do not edit the generated report. Any changes will be reported as academic dishonesty

---
## GitHub Info
- GitHub repo name: mackenziew814/cs425-p4
- The repository visibility is public.
- The workflow was triggered by mackenziew814
