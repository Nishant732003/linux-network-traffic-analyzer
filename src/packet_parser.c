#include "packet_parser.h"
#include <arpa/inet.h>
#include <stdio.h>

int parse_ethernet(const uint8_t *packet, size_t caplen,
                   const struct ethernet_header **eth) {
    if (caplen < sizeof(struct ethernet_header)) {
        return -1;
    }
    *eth = (const struct ethernet_header *)packet;
    return 0;
}

int parse_ipv4(const uint8_t *data, size_t len,
               const struct ipv4_header **ip, size_t *header_len) {
    if (len < sizeof(struct ipv4_header)) {
        return -1;
    }
    const struct ipv4_header *h = (const struct ipv4_header *)data;
    uint8_t version = h->version_ihl >> 4;
    size_t ihl = (size_t)(h->version_ihl & 0x0F) * 4;

    if (version != 4 || ihl < 20 || ihl > len) {
        return -1;
    }
    *ip = h;
    *header_len = ihl;
    return 0;
}

int parse_tcp(const uint8_t *data, size_t len, const struct tcp_header **tcp) {
    if (len < sizeof(struct tcp_header)) {
        return -1;
    }
    const struct tcp_header *h = (const struct tcp_header *)data;
    size_t hlen = (size_t)(h->data_offset >> 4) * 4;
    if (hlen < 20 || hlen > len) {
        return -1;
    }
    *tcp = h;
    return 0;
}

int parse_udp(const uint8_t *data, size_t len, const struct udp_header **udp) {
    if (len < sizeof(struct udp_header)) {
        return -1;
    }
    *udp = (const struct udp_header *)data;
    return 0;
}

const char *ethertype_name(uint16_t t) {
    switch (t) {
        case ETHERTYPE_IPV4: return "IPv4";
        case ETHERTYPE_ARP:  return "ARP";
        case ETHERTYPE_IPV6: return "IPv6";
        default:             return "Other";
    }
}

const char *protocol_name(uint8_t proto) {
    switch (proto) {
        case IPPROTO_ICMP: return "ICMP";
        case IPPROTO_TCP:  return "TCP";
        case IPPROTO_UDP:  return "UDP";
        default:           return "Other";
    }
}

void format_mac(const uint8_t mac[ETHER_ADDR_LEN], char *buf, size_t buflen) {
    snprintf(buf, buflen, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void format_ip(uint32_t ip_net_order, char *buf, size_t buflen) {
    struct in_addr addr;
    addr.s_addr = ip_net_order;
    inet_ntop(AF_INET, &addr, buf, buflen);
}

void format_tcp_flags(uint8_t flags, char *buf, size_t buflen) {
    snprintf(buf, buflen, "%s%s%s%s%s",
             (flags & TCP_SYN) ? "S" : "",
             (flags & TCP_ACK) ? "A" : "",
             (flags & TCP_FIN) ? "F" : "",
             (flags & TCP_RST) ? "R" : "",
             (flags & TCP_PSH) ? "P" : "");
}

int parse_icmp(const uint8_t *data, size_t len, const struct icmp_header **icmp) {
    if (len < sizeof(struct icmp_header)) {
        return -1;
    }
    *icmp = (const struct icmp_header *)data;
    return 0;
}

const char *icmp_type_name(uint8_t type) {
    switch (type) {
        case 0:  return "Echo Reply";
        case 3:  return "Dest Unreachable";
        case 8:  return "Echo Request";
        case 11: return "Time Exceeded";
        default: return "Other";
    }
}
