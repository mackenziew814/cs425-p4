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
