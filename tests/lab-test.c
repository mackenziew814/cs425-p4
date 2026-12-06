#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include "harness/unity.h"
#include "../src/lab.h"

void setUp(void) {}
void tearDown(void) {}

/* Fill in a valid IPv4 header checksum for a 20 byte header at ip. */
static void fix_ip_cksum(uint8_t *ip)
{
  ip[10] = ip[11] = 0;
  uint16_t c = (uint16_t)~csum_fold(csum_add(ip, 20, 0));
  ip[10] = (uint8_t)(c >> 8);
  ip[11] = (uint8_t)c;
}

/* Build Ethernet + IPv4 (no options) header for proto with total length. */
static void build_ip(uint8_t *f, uint8_t proto, uint16_t total)
{
  memset(f, 0, 14 + 20);
  f[12] = 0x08;
  f[13] = 0x00;
  uint8_t *ip = f + 14;
  ip[0] = 0x45;
  ip[2] = (uint8_t)(total >> 8);
  ip[3] = (uint8_t)total;
  ip[8] = 64;
  ip[9] = proto;
  ip[12] = 10; ip[15] = 1;  /* 10.0.0.1 */
  ip[16] = 10; ip[19] = 2;  /* 10.0.0.2 */
  fix_ip_cksum(ip);
}

void test_byte_readers(void)
{
  const uint8_t b[] = {0xa1, 0xb2, 0xc3, 0xd4};
  TEST_ASSERT_EQUAL_HEX32(0xa1b2c3d4, rd32be(b));
  TEST_ASSERT_EQUAL_HEX32(0xd4c3b2a1, rd32le(b));
  TEST_ASSERT_EQUAL_HEX16(0xa1b2, rd16be(b));
  TEST_ASSERT_EQUAL_HEX16(0xb2a1, rd16le(b));
}

void test_checksum_odd_length(void)
{
  const uint8_t b[] = {0x01, 0x02, 0x03};
  TEST_ASSERT_EQUAL_HEX16(0x0402, csum_fold(csum_add(b, 3, 0)));
}

void test_short_ethernet(void)
{
  uint8_t f[13] = {0};
  char out[DESC_MAX];
  flow_key k;
  TEST_ASSERT_FALSE(decode_frame(f, sizeof f, sizeof f, out, sizeof out, &k));
  TEST_ASSERT_EQUAL_STRING("malformed Ethernet", out);
}

void test_other_ethertype(void)
{
  uint8_t f[14] = {0};
  f[12] = 0x86;
  f[13] = 0xdd;
  char out[DESC_MAX];
  flow_key k;
  decode_frame(f, sizeof f, sizeof f, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("Ethernet type=0x86dd", out);
}

void test_arp_request_and_reply(void)
{
  uint8_t f[42] = {0};
  f[12] = 0x08; f[13] = 0x06;
  uint8_t *a = f + 14;
  a[1] = 1; a[2] = 0x08; a[4] = 6; a[5] = 4; a[7] = 1;
  const uint8_t mac[] = {0x00, 0x22, 0x5f, 0x4d, 0x5e, 0x6f};
  memcpy(a + 8, mac, 6);
  a[14] = 68; a[15] = 85; a[16] = 2; a[17] = 1;
  a[24] = 68; a[25] = 85; a[26] = 2; a[27] = 101;
  char out[DESC_MAX];
  flow_key k;
  decode_frame(f, sizeof f, sizeof f, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("ARP request who-has 68.85.2.101 tell 68.85.2.1", out);
  a[7] = 2;
  decode_frame(f, sizeof f, sizeof f, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("ARP reply 68.85.2.1 is-at 00:22:5f:4d:5e:6f", out);
  a[7] = 9;
  decode_frame(f, sizeof f, sizeof f, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("ARP op=9", out);
  a[4] = 8;
  decode_frame(f, sizeof f, sizeof f, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("malformed ARP", out);
}

void test_ipv4_bad_checksum_and_fragment(void)
{
  uint8_t f[60];
  char out[DESC_MAX];
  flow_key k;
  build_ip(f, 17, 28);
  f[14 + 10] ^= 0xff;
  decode_frame(f, 60, 60, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 bad-header-cksum", out);

  build_ip(f, 17, 28);
  f[14 + 6] = 0x20; /* more fragments */
  fix_ip_cksum(f + 14);
  decode_frame(f, 60, 60, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=17 fragment", out);
}

void test_ipv4_total_length_past_capture(void)
{
  uint8_t f[54];
  char out[DESC_MAX];
  flow_key k;
  build_ip(f, 47, 100);
  decode_frame(f, 34, 34, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("malformed IPv4", out);
  /* Same frame cut by snaplen is fine. */
  decode_frame(f, 34, 114, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("IPv4 10.0.0.1 > 10.0.0.2 proto=47", out);
}

void test_udp_padding_and_checksum(void)
{
  uint8_t f[60];
  memset(f, 0, sizeof f);
  build_ip(f, 17, 28);
  uint8_t *u = f + 34;
  u[0] = 0x13; u[1] = 0x88; /* 5000 */
  u[2] = 0x17; u[3] = 0x70; /* 6000 */
  u[5] = 8;
  char out[DESC_MAX];
  flow_key k;
  TEST_ASSERT_TRUE(decode_frame(f, 60, 60, out, sizeof out, &k));
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=0 cksum=none", out);
  TEST_ASSERT_EQUAL_UINT16(5000, k.src_port);

  u[6] = 0x12; u[7] = 0x34;
  decode_frame(f, 60, 60, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("UDP 10.0.0.1:5000 > 10.0.0.2:6000 len=0 cksum=bad", out);

  u[5] = 30; /* longer than the IPv4 payload */
  decode_frame(f, 60, 60, out, sizeof out, &k);
  TEST_ASSERT_EQUAL_STRING("malformed UDP", out);
}

void test_tcp_flags_and_malformed(void)
{
  uint8_t f[54];
  build_ip(f, 6, 40);
  uint8_t *t = f + 34;
  memset(t, 0, 20);
  t[12] = 0x50;
  t[13] = 0x00;
  char out[DESC_MAX];
  flow_key k;
  TEST_ASSERT_TRUE(decode_frame(f, 54, 54, out, sizeof out, &k));
  TEST_ASSERT_NOT_NULL(strstr(out, "[none]"));
  t[13] = 0xff;
  decode_frame(f, 54, 54, out, sizeof out, &k);
  TEST_ASSERT_NOT_NULL(strstr(out, "[FSRPUEW.]"));
  t[12] = 0x40; /* data offset 4 */
  TEST_ASSERT_FALSE(decode_frame(f, 54, 54, out, sizeof out, &k));
  TEST_ASSERT_EQUAL_STRING("malformed TCP", out);
}

void test_flow_table_both_directions(void)
{
  flow_table t = {0};
  flow_key a = {17, 1, 2, 10, 20};
  flow_key b = {17, 2, 1, 20, 10};
  flow_key c = {6, 1, 2, 10, 20};
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &a, 100));
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &b, 50));
  TEST_ASSERT_EQUAL_INT(0, flow_table_add(&t, &c, 60));
  TEST_ASSERT_EQUAL_size_t(2, t.count);
  TEST_ASSERT_EQUAL_UINT64(2, t.items[0].packets);
  TEST_ASSERT_EQUAL_UINT64(150, t.items[0].bytes);
  TEST_ASSERT_EQUAL_UINT32(1, t.items[0].key.src_ip);
  flow_table_free(&t);
}

void test_process_capture_file_errors(void)
{
  FILE *sink = fopen("/dev/null", "w");
  TEST_ASSERT_NOT_NULL(sink);
  uint8_t hdr[24] = {0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0};
  hdr[20] = 1;
  TEST_ASSERT_EQUAL_INT(EXIT_OK, process_capture(hdr, 24, false, sink, sink));
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, process_capture(hdr, 10, false, sink, sink));

  uint8_t ng[24] = {0x0a, 0x0d, 0x0d, 0x0a};
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, process_capture(ng, 24, false, sink, sink));

  hdr[20] = 101;
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, process_capture(hdr, 24, false, sink, sink));
  hdr[20] = 1;
  hdr[4] = 3;
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, process_capture(hdr, 24, false, sink, sink));
  hdr[4] = 2;
  hdr[0] = 0;
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, process_capture(hdr, 24, false, sink, sink));
  hdr[0] = 0xd4;

  /* One record claiming caplen > origlen. */
  uint8_t file[24 + 16 + 14];
  memset(file, 0, sizeof file);
  memcpy(file, hdr, 24);
  file[24 + 8] = 14;
  file[24 + 12] = 10;
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, process_capture(file, sizeof file, false, sink, sink));
  /* Record data past end of file. */
  file[24 + 8] = 200;
  file[24 + 12] = 200;
  TEST_ASSERT_EQUAL_INT(EXIT_BADFILE, process_capture(file, sizeof file, false, sink, sink));
  /* Valid single short frame. */
  file[24 + 8] = 14;
  file[24 + 12] = 14;
  TEST_ASSERT_EQUAL_INT(EXIT_OK, process_capture(file, sizeof file, false, sink, sink));
  TEST_ASSERT_EQUAL_INT(EXIT_OK, process_capture(file, sizeof file, true, sink, sink));
  fclose(sink);
}

int main(void) {
  UNITY_BEGIN();
  RUN_TEST(test_byte_readers);
  RUN_TEST(test_checksum_odd_length);
  RUN_TEST(test_short_ethernet);
  RUN_TEST(test_other_ethertype);
  RUN_TEST(test_arp_request_and_reply);
  RUN_TEST(test_ipv4_bad_checksum_and_fragment);
  RUN_TEST(test_ipv4_total_length_past_capture);
  RUN_TEST(test_udp_padding_and_checksum);
  RUN_TEST(test_tcp_flags_and_malformed);
  RUN_TEST(test_flow_table_both_directions);
  RUN_TEST(test_process_capture_file_errors);
  return UNITY_END();
}
