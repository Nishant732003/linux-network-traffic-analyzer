#ifndef PACKET_PARSER_H
#define PACKET_PARSER_H

#include <stdint.h>
#include <stddef.h>
#include <netinet/in.h>

#define ETHER_ADDR_LEN 6
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP  0x0806
#define ETHERTYPE_IPV6 0x86DD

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

int parse_ethernet(const uint8_t *packet, size_t caplen,
                   const struct ethernet_header **eth);
int parse_ipv4(const uint8_t *data, size_t len,
               const struct ipv4_header **ip, size_t *header_len);

const char *ethertype_name(uint16_t ethertype_host_order);
const char *protocol_name(uint8_t proto);
void format_mac(const uint8_t mac[ETHER_ADDR_LEN], char *buf, size_t buflen);
void format_ip(uint32_t ip_net_order, char *buf, size_t buflen);

#endif
