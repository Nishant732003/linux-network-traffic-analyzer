#ifndef PACKET_PARSER_H
#define PACKET_PARSER_H

#include <stdint.h>
#include <stddef.h>
#include <netinet/in.h>

#define ETHER_ADDR_LEN 6
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP  0x0806
#define ETHERTYPE_IPV6 0x86DD

#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_PSH 0x08
#define TCP_ACK 0x10

struct ethernet_header {
    uint8_t  dst_mac[ETHER_ADDR_LEN];
    uint8_t  src_mac[ETHER_ADDR_LEN];
    uint16_t ethertype;
} __attribute__((packed));

struct ipv4_header {
    uint8_t  version_ihl;
    uint8_t  tos;
    uint16_t total_len;
    uint16_t id;
    uint16_t flags_frag;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t checksum;
    uint32_t src_ip;
    uint32_t dst_ip;
} __attribute__((packed));

struct tcp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq;
    uint32_t ack;
    uint8_t  data_offset;
    uint8_t  flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent;
} __attribute__((packed));

struct udp_header {
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t length;
    uint16_t checksum;
} __attribute__((packed));

int parse_ethernet(const uint8_t *packet, size_t caplen,
                   const struct ethernet_header **eth);
int parse_ipv4(const uint8_t *data, size_t len,
               const struct ipv4_header **ip, size_t *header_len);
int parse_tcp(const uint8_t *data, size_t len, const struct tcp_header **tcp);
int parse_udp(const uint8_t *data, size_t len, const struct udp_header **udp);

const char *ethertype_name(uint16_t ethertype_host_order);
const char *protocol_name(uint8_t proto);
void format_mac(const uint8_t mac[ETHER_ADDR_LEN], char *buf, size_t buflen);
void format_ip(uint32_t ip_net_order, char *buf, size_t buflen);
void format_tcp_flags(uint8_t flags, char *buf, size_t buflen);


struct icmp_header {
    uint8_t  type;
    uint8_t  code;
    uint16_t checksum;
    uint16_t id;
    uint16_t seq;
} __attribute__((packed));

int parse_icmp(const uint8_t *data, size_t len, const struct icmp_header **icmp);
const char *icmp_type_name(uint8_t type);

#endif
