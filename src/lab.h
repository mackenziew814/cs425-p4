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
