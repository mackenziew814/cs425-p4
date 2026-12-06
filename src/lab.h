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

/* Sizes of the fixed headers we parse. */
#define PCAP_FILE_HDR_LEN 24
#define PCAP_REC_HDR_LEN 16
#define ETH_HDR_LEN 14
#define ARP_LEN 28
#define IPV4_MIN_HDR_LEN 20
#define TCP_MIN_HDR_LEN 20
#define UDP_HDR_LEN 8

#define PCAP_MAGIC 0xa1b2c3d4u

#define IPPROTO_TCP_NUM 6
#define IPPROTO_UDP_NUM 17

/* Big enough for the longest description line we produce. */
#define DESC_MAX 256

/**
 * @brief Read a 16 bit big endian (network order) value, one byte at a time.
 */
uint16_t rd16be(const uint8_t *p);

/**
 * @brief Read a 32 bit big endian (network order) value, one byte at a time.
 */
uint32_t rd32be(const uint8_t *p);

/**
 * @brief Read a 32 bit little endian value, one byte at a time.
 */
uint32_t rd32le(const uint8_t *p);

/**
 * @brief Read a 16 bit little endian value, one byte at a time.
 */
uint16_t rd16le(const uint8_t *p);

/**
 * @brief Add 16 bit big endian words of a buffer into a one's complement
 * accumulator. An odd trailing byte is padded with a zero byte.
 *
 * @param data  bytes to sum
 * @param len   number of bytes
 * @param sum   running sum to add to
 * @return the new (unfolded) running sum
 */
uint32_t csum_add(const uint8_t *data, size_t len, uint32_t sum);

/**
 * @brief Fold a running sum to 16 bits with end around carry.
 */
uint16_t csum_fold(uint32_t sum);

/**
 * @brief The transport flow a frame belongs to, filled in by decode_frame
 * when the frame produced a TCP or UDP line.
 */
typedef struct
{
  uint8_t proto;     /* 6 or 17 */
  uint32_t src_ip;
  uint32_t dst_ip;
  uint16_t src_port;
  uint16_t dst_port;
} flow_key;

/**
 * @brief Decode one Ethernet frame and write its description into out.
 *
 * Never reads past data[caplen - 1].
 *
 * @param data    the captured frame bytes
 * @param caplen  number of captured bytes
 * @param origlen the frame's length on the wire
 * @param out     buffer for the description (no frame number or time)
 * @param outsz   size of out
 * @param key     set when the frame is a TCP or UDP frame
 * @return true if the frame produced a TCP or UDP line (and key is valid)
 */
bool decode_frame(const uint8_t *data, uint32_t caplen, uint32_t origlen,
                  char *out, size_t outsz, flow_key *key);

/** One row of the flow summary. */
typedef struct
{
  flow_key key; /* side A is key.src_*, side B is key.dst_* */
  uint64_t packets;
  uint64_t bytes;
} flow;

/** Flows in the order they were first seen. */
typedef struct
{
  flow *items;
  size_t count;
  size_t cap;
} flow_table;

/**
 * @brief Count one frame against its flow, adding a new flow if needed.
 * @return 0 on success, -1 if memory ran out
 */
int flow_table_add(flow_table *t, const flow_key *key, uint32_t origlen);

/** @brief Free a flow table's memory and reset it to empty. */
void flow_table_free(flow_table *t);

/** @brief Print the flow summary lines. */
void flow_table_print(const flow_table *t, FILE *out);

/**
 * @brief Parse a whole pcap file held in memory and print the report.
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
