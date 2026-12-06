#include "lab.h"
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Byte readers: every value is built one byte at a time with shifts. */
/* ------------------------------------------------------------------ */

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

/* ------------------------------------------------------------------ */
/* Internet checksum                                                   */
/* ------------------------------------------------------------------ */

uint32_t csum_add(const uint8_t *data, size_t len, uint32_t sum)
{
  size_t i = 0;
  for (; i + 1 < len; i += 2)
  {
    sum += rd16be(data + i);
    /* Fold early so a long buffer can never overflow 32 bits. */
    sum = (sum & 0xffffu) + (sum >> 16);
  }
  if (i < len)
  {
    sum += (uint32_t)data[i] << 8;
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

/* Verify a TCP or UDP checksum over the pseudo header plus seg_len bytes. */
static bool transport_cksum_ok(const uint8_t *ip, uint8_t proto,
                               const uint8_t *seg, uint32_t seg_len)
{
  uint8_t pseudo[12];
  memcpy(pseudo, ip + 12, 8); /* source and destination address */
  pseudo[8] = 0;
  pseudo[9] = proto;
  pseudo[10] = (uint8_t)(seg_len >> 8);
  pseudo[11] = (uint8_t)(seg_len & 0xffu);
  uint32_t sum = csum_add(pseudo, sizeof pseudo, 0);
  sum = csum_add(seg, seg_len, sum);
  return csum_fold(sum) == 0xffffu;
}

/* ------------------------------------------------------------------ */
/* Formatting helpers                                                  */
/* ------------------------------------------------------------------ */

static void fmt_ip(uint32_t ip, char buf[16])
{
  snprintf(buf, 16, "%u.%u.%u.%u", (unsigned)(ip >> 24) & 0xffu,
           (unsigned)(ip >> 16) & 0xffu, (unsigned)(ip >> 8) & 0xffu,
           (unsigned)ip & 0xffu);
}

static void fmt_mac(const uint8_t *m, char buf[18])
{
  snprintf(buf, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3],
           m[4], m[5]);
}

static void fmt_tcp_flags(uint8_t flags, char buf[16])
{
  /* Letter order required by the spec, with the bit for each. */
  static const struct
  {
    uint8_t bit;
    char letter;
  } order[] = {{0x01, 'F'}, {0x02, 'S'}, {0x04, 'R'}, {0x08, 'P'},
               {0x20, 'U'}, {0x40, 'E'}, {0x80, 'W'}};
  size_t n = 0;

  if (flags == 0)
  {
    snprintf(buf, 16, "none");
    return;
  }
  for (size_t i = 0; i < sizeof order / sizeof order[0]; i++)
  {
    if (flags & order[i].bit)
    {
      buf[n++] = order[i].letter;
    }
  }
  if (flags & 0x10)
  {
    buf[n++] = '.';
  }
  buf[n] = '\0';
}

/* ------------------------------------------------------------------ */
/* Per-protocol decoders                                               */
/* ------------------------------------------------------------------ */

static void decode_arp(const uint8_t *arp, uint32_t len, char *out,
                       size_t outsz)
{
  if (len < ARP_LEN || rd16be(arp) != 1 || rd16be(arp + 2) != 0x0800 ||
      arp[4] != 6 || arp[5] != 4)
  {
    snprintf(out, outsz, "malformed ARP");
    return;
  }

  uint16_t op = rd16be(arp + 6);
  char sha[18], spa[16], tpa[16];
  fmt_mac(arp + 8, sha);
  fmt_ip(rd32be(arp + 14), spa);
  fmt_ip(rd32be(arp + 24), tpa);

  if (op == 1)
  {
    snprintf(out, outsz, "ARP request who-has %s tell %s", tpa, spa);
  }
  else if (op == 2)
  {
    snprintf(out, outsz, "ARP reply %s is-at %s", spa, sha);
  }
  else
  {
    snprintf(out, outsz, "ARP op=%u", (unsigned)op);
  }
}

/*
 * ip       start of the IPv4 header
 * hlen     IPv4 header length in bytes
 * seg      start of the transport header
 * seg_cap  transport bytes we actually have (never past the total length)
 * seg_len  transport bytes according to the IPv4 total length
 */
static bool decode_tcp(const uint8_t *ip, const uint8_t *seg, uint32_t seg_cap,
                       uint32_t seg_len, char *out, size_t outsz,
                       flow_key *key)
{
  if (seg_cap < TCP_MIN_HDR_LEN)
  {
    snprintf(out, outsz, "malformed TCP");
    return false;
  }
  uint32_t doff = (uint32_t)(seg[12] >> 4) * 4u;
  if (doff < TCP_MIN_HDR_LEN || doff > seg_cap)
  {
    snprintf(out, outsz, "malformed TCP");
    return false;
  }

  uint32_t src = rd32be(ip + 12);
  uint32_t dst = rd32be(ip + 16);
  uint16_t sport = rd16be(seg);
  uint16_t dport = rd16be(seg + 2);
  uint32_t seq = rd32be(seg + 4);
  uint32_t ack = rd32be(seg + 8);
  uint16_t win = rd16be(seg + 14);
  uint32_t payload = seg_len - doff;

  const char *ck;
  if (seg_cap < seg_len)
  {
    ck = "partial";
  }
  else
  {
    ck = transport_cksum_ok(ip, IPPROTO_TCP_NUM, seg, seg_len) ? "ok" : "bad";
  }

  char s[16], d[16], fl[16];
  fmt_ip(src, s);
  fmt_ip(dst, d);
  fmt_tcp_flags(seg[13], fl);
  snprintf(out, outsz,
           "TCP %s:%u > %s:%u [%s] seq=%" PRIu32 " ack=%" PRIu32
           " win=%u len=%" PRIu32 " cksum=%s",
           s, (unsigned)sport, d, (unsigned)dport, fl, seq, ack,
           (unsigned)win, payload, ck);

  key->proto = IPPROTO_TCP_NUM;
  key->src_ip = src;
  key->dst_ip = dst;
  key->src_port = sport;
  key->dst_port = dport;
  return true;
}

static bool decode_udp(const uint8_t *ip, const uint8_t *seg, uint32_t seg_cap,
                       uint32_t seg_len, char *out, size_t outsz,
                       flow_key *key)
{
  if (seg_cap < UDP_HDR_LEN)
  {
    snprintf(out, outsz, "malformed UDP");
    return false;
  }
  uint16_t ulen = rd16be(seg + 4);
  if (ulen < UDP_HDR_LEN || ulen > seg_len)
  {
    snprintf(out, outsz, "malformed UDP");
    return false;
  }

  uint32_t src = rd32be(ip + 12);
  uint32_t dst = rd32be(ip + 16);
  uint16_t sport = rd16be(seg);
  uint16_t dport = rd16be(seg + 2);

  const char *ck;
  if (rd16be(seg + 6) == 0)
  {
    ck = "none";
  }
  else if (ulen > seg_cap)
  {
    ck = "partial";
  }
  else
  {
    ck = transport_cksum_ok(ip, IPPROTO_UDP_NUM, seg, ulen) ? "ok" : "bad";
  }

  char s[16], d[16];
  fmt_ip(src, s);
  fmt_ip(dst, d);
  snprintf(out, outsz, "UDP %s:%u > %s:%u len=%u cksum=%s", s,
           (unsigned)sport, d, (unsigned)dport, (unsigned)ulen - 8u, ck);

  key->proto = IPPROTO_UDP_NUM;
  key->src_ip = src;
  key->dst_ip = dst;
  key->src_port = sport;
  key->dst_port = dport;
  return true;
}

static bool decode_ipv4(const uint8_t *ip, uint32_t cap, bool snapped,
                        char *out, size_t outsz, flow_key *key)
{
  if (cap < IPV4_MIN_HDR_LEN)
  {
    snprintf(out, outsz, "malformed IPv4");
    return false;
  }

  unsigned version = ip[0] >> 4;
  uint32_t hlen = (uint32_t)(ip[0] & 0x0fu) * 4u;
  uint32_t total = rd16be(ip + 2);

  if (version != 4 || hlen < IPV4_MIN_HDR_LEN || hlen > cap || total < hlen ||
      (total > cap && !snapped))
  {
    snprintf(out, outsz, "malformed IPv4");
    return false;
  }

  uint8_t proto = ip[9];
  char s[16], d[16];
  fmt_ip(rd32be(ip + 12), s);
  fmt_ip(rd32be(ip + 16), d);

  if (csum_fold(csum_add(ip, hlen, 0)) != 0xffffu)
  {
    snprintf(out, outsz, "IPv4 %s > %s proto=%u bad-header-cksum", s, d,
             (unsigned)proto);
    return false;
  }

  uint16_t frag = rd16be(ip + 6);
  if ((frag & 0x2000u) || (frag & 0x1fffu))
  {
    snprintf(out, outsz, "IPv4 %s > %s proto=%u fragment", s, d,
             (unsigned)proto);
    return false;
  }

  /* Bytes past the total length are Ethernet padding: never look at them. */
  uint32_t have = total < cap ? total : cap;
  const uint8_t *seg = ip + hlen;
  uint32_t seg_cap = have - hlen;
  uint32_t seg_len = total - hlen;

  if (proto == IPPROTO_TCP_NUM)
  {
    return decode_tcp(ip, seg, seg_cap, seg_len, out, outsz, key);
  }
  if (proto == IPPROTO_UDP_NUM)
  {
    return decode_udp(ip, seg, seg_cap, seg_len, out, outsz, key);
  }
  snprintf(out, outsz, "IPv4 %s > %s proto=%u", s, d, (unsigned)proto);
  return false;
}

bool decode_frame(const uint8_t *data, uint32_t caplen, uint32_t origlen,
                  char *out, size_t outsz, flow_key *key)
{
  if (caplen < ETH_HDR_LEN)
  {
    snprintf(out, outsz, "malformed Ethernet");
    return false;
  }

  uint16_t type = rd16be(data + 12);
  const uint8_t *payload = data + ETH_HDR_LEN;
  uint32_t plen = caplen - ETH_HDR_LEN;

  switch (type)
  {
  case 0x0806:
    decode_arp(payload, plen, out, outsz);
    return false;
  case 0x0800:
    return decode_ipv4(payload, plen, caplen < origlen, out, outsz, key);
  default:
    snprintf(out, outsz, "Ethernet type=0x%04x", (unsigned)type);
    return false;
  }
}

/* ------------------------------------------------------------------ */
/* Flow table                                                          */
/* ------------------------------------------------------------------ */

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
    char a[16], b[16];
    fmt_ip(f->key.src_ip, a);
    fmt_ip(f->key.dst_ip, b);
    fprintf(out, "%s %s:%u <> %s:%u packets=%" PRIu64 " bytes=%" PRIu64 "\n",
            f->key.proto == IPPROTO_TCP_NUM ? "TCP" : "UDP", a,
            (unsigned)f->key.src_port, b, (unsigned)f->key.dst_port,
            f->packets, f->bytes);
  }
}

/* ------------------------------------------------------------------ */
/* pcap file walker                                                    */
/* ------------------------------------------------------------------ */

int process_capture(const uint8_t *buf, size_t len, bool summary_only,
                    FILE *out, FILE *err)
{
  if (len >= 4 && buf[0] == 0x0a && buf[1] == 0x0d && buf[2] == 0x0d &&
      buf[3] == 0x0a)
  {
    fprintf(err, "error: this is a pcapng file, not pcap; save it as "
                 "Wireshark/tcpdump/... - pcap\n");
    return EXIT_BADFILE;
  }
  if (len < PCAP_FILE_HDR_LEN)
  {
    fprintf(err, "error: file is %zu bytes, shorter than the %d byte pcap "
                 "file header\n",
            len, PCAP_FILE_HDR_LEN);
    return EXIT_BADFILE;
  }

  /* The magic number tells us the byte order of the pcap headers. */
  uint32_t (*rd32)(const uint8_t *);
  uint16_t (*rd16)(const uint8_t *);
  if (rd32le(buf) == PCAP_MAGIC)
  {
    rd32 = rd32le;
    rd16 = rd16le;
  }
  else if (rd32be(buf) == PCAP_MAGIC)
  {
    rd32 = rd32be;
    rd16 = rd16be;
  }
  else
  {
    fprintf(err, "error: bad magic number 0x%08" PRIx32
                 ", not a pcap file\n",
            rd32be(buf));
    return EXIT_BADFILE;
  }

  uint16_t major = rd16(buf + 4);
  if (major != 2)
  {
    fprintf(err, "error: unsupported pcap major version %u\n",
            (unsigned)major);
    return EXIT_BADFILE;
  }
  uint32_t linktype = rd32(buf + 20);
  if (linktype != 1)
  {
    fprintf(err, "error: link type %" PRIu32 " is not Ethernet (1)\n",
            linktype);
    return EXIT_BADFILE;
  }

  flow_table flows = {0};
  size_t off = PCAP_FILE_HDR_LEN;
  unsigned long frame = 0;
  uint32_t first_sec = 0, first_usec = 0;
  int status = EXIT_OK;

  while (off < len)
  {
    frame++;
    size_t left = len - off;
    if (left < PCAP_REC_HDR_LEN)
    {
      fflush(out); /* keep frame lines ahead of the error message */
      fprintf(err,
              "error: frame %lu: record header runs past end of file "
              "(%zu of %d bytes present)\n",
              frame, left, PCAP_REC_HDR_LEN);
      status = EXIT_BADFILE;
      break;
    }

    const uint8_t *rec = buf + off;
    uint32_t ts_sec = rd32(rec);
    uint32_t ts_usec = rd32(rec + 4);
    uint32_t caplen = rd32(rec + 8);
    uint32_t origlen = rd32(rec + 12);
    off += PCAP_REC_HDR_LEN;
    left -= PCAP_REC_HDR_LEN;

    if (caplen > origlen)
    {
      fflush(out); /* keep frame lines ahead of the error message */
      fprintf(err,
              "error: frame %lu: captured length %" PRIu32
              " is more than original length %" PRIu32 "\n",
              frame, caplen, origlen);
      status = EXIT_BADFILE;
      break;
    }
    if (caplen > left)
    {
      fflush(out); /* keep frame lines ahead of the error message */
      fprintf(err,
              "error: frame %lu: record data runs past end of file "
              "(%" PRIu32 " bytes claimed, %zu present)\n",
              frame, caplen, left);
      status = EXIT_BADFILE;
      break;
    }

    if (frame == 1)
    {
      first_sec = ts_sec;
      first_usec = ts_usec;
    }

    char desc[DESC_MAX];
    flow_key key;
    bool is_flow = decode_frame(buf + off, caplen, origlen, desc, sizeof desc,
                                &key);
    if (is_flow && flow_table_add(&flows, &key, origlen) != 0)
    {
      fprintf(err, "error: out of memory\n"); // GCOVR_EXCL_LINE
      status = EXIT_BADFILE;                  // GCOVR_EXCL_LINE
      break;                                  // GCOVR_EXCL_LINE
    }

    if (!summary_only)
    {
      int64_t us = ((int64_t)ts_sec - (int64_t)first_sec) * 1000000 +
                   ((int64_t)ts_usec - (int64_t)first_usec);
      const char *sign = us < 0 ? "-" : "";
      uint64_t mag = us < 0 ? (uint64_t)(-us) : (uint64_t)us;
      fprintf(out, "%lu %s%" PRIu64 ".%06" PRIu64 " %s\n", frame, sign,
              mag / 1000000u, mag % 1000000u, desc);
    }

    off += caplen;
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
