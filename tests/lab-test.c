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
