#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include "packet_parser.h"

static int passed = 0, failed = 0;

#define CHECK(cond, name) do {                         \
    if (cond) { passed++; printf("  PASS  %s\n", name); } \
    else      { failed++; printf("  FAIL  %s\n", name); } \
} while (0)

/* Ethernet: dst ff:ff:ff:ff:ff:ff, src 00:11:22:33:44:55, type 0x0800 */
static const uint8_t ETH[14] = {
    0xff,0xff,0xff,0xff,0xff,0xff, 0x00,0x11,0x22,0x33,0x44,0x55, 0x08,0x00
};

/* IPv4: v4 IHL5, TTL 64, proto TCP(6), 192.168.64.5 -> 8.8.8.8 */
static const uint8_t IP[20] = {
    0x45,0x00,0x00,0x28, 0x1c,0x46,0x40,0x00,
    0x40,0x06,0x00,0x00,
    0xc0,0xa8,0x40,0x05,
    0x08,0x08,0x08,0x08
};

/* TCP: 54321 -> 443, SYN, data offset 5 */
static const uint8_t TCP[20] = {
    0xd4,0x31, 0x01,0xbb,
    0x00,0x00,0x00,0x01,
    0x00,0x00,0x00,0x00,
    0x50,0x02, 0xff,0xff,
    0x00,0x00, 0x00,0x00
};

static void test_ethernet(void) {
    printf("Ethernet\n");
    const struct ethernet_header *eth;
    char mac[18];

    CHECK(parse_ethernet(ETH, sizeof(ETH), &eth) == 0, "valid frame accepted");
    format_mac(eth->src_mac, mac, sizeof(mac));
    CHECK(strcmp(mac, "00:11:22:33:44:55") == 0, "source MAC formatted");
    CHECK(ntohs(eth->ethertype) == ETHERTYPE_IPV4, "ethertype is IPv4");
    CHECK(parse_ethernet(ETH, 13, &eth) == -1, "13-byte frame rejected");
    CHECK(parse_ethernet(ETH, 0, &eth) == -1, "empty frame rejected");
}

static void test_ipv4(void) {
    printf("IPv4\n");
    const struct ipv4_header *ip;
    size_t hlen = 0;
    char buf[16];
    uint8_t p[20];

    CHECK(parse_ipv4(IP, sizeof(IP), &ip, &hlen) == 0, "valid header accepted");
    CHECK(hlen == 20, "header length is 20");
    CHECK(ip->ttl == 64, "TTL is 64");
    CHECK(ip->protocol == IPPROTO_TCP, "protocol is TCP");
    format_ip(ip->src_ip, buf, sizeof(buf));
    CHECK(strcmp(buf, "192.168.64.5") == 0, "source IP formatted");
    format_ip(ip->dst_ip, buf, sizeof(buf));
    CHECK(strcmp(buf, "8.8.8.8") == 0, "destination IP formatted");

    CHECK(parse_ipv4(IP, 19, &ip, &hlen) == -1, "19 bytes rejected (truncated)");

    memcpy(p, IP, sizeof(p)); p[0] = 0x65;
    CHECK(parse_ipv4(p, sizeof(p), &ip, &hlen) == -1, "version 6 rejected");

    memcpy(p, IP, sizeof(p)); p[0] = 0x44;
    CHECK(parse_ipv4(p, sizeof(p), &ip, &hlen) == -1, "IHL below 5 rejected");

    memcpy(p, IP, sizeof(p)); p[0] = 0x4f;
    CHECK(parse_ipv4(p, sizeof(p), &ip, &hlen) == -1, "IHL larger than data rejected");
}

static void test_tcp(void) {
    printf("TCP\n");
    const struct tcp_header *tcp;
    char flags[8];
    uint8_t p[20];

    CHECK(parse_tcp(TCP, sizeof(TCP), &tcp) == 0, "valid header accepted");
    CHECK(ntohs(tcp->src_port) == 54321, "source port 54321");
    CHECK(ntohs(tcp->dst_port) == 443, "destination port 443");
    format_tcp_flags(tcp->flags, flags, sizeof(flags));
    CHECK(strcmp(flags, "S") == 0, "SYN flag formatted as S");

    CHECK(parse_tcp(TCP, 19, &tcp) == -1, "19 bytes rejected (truncated)");

    memcpy(p, TCP, sizeof(p)); p[12] = 0x40;
    CHECK(parse_tcp(p, sizeof(p), &tcp) == -1, "data offset below 5 rejected");

    memcpy(p, TCP, sizeof(p)); p[12] = 0xf0;
    CHECK(parse_tcp(p, sizeof(p), &tcp) == -1, "data offset larger than data rejected");

    memcpy(p, TCP, sizeof(p)); p[13] = TCP_SYN | TCP_ACK;
    parse_tcp(p, sizeof(p), &tcp);
    format_tcp_flags(tcp->flags, flags, sizeof(flags));
    CHECK(strcmp(flags, "SA") == 0, "SYN+ACK formatted as SA");
}

static void test_names(void) {
    printf("Names\n");
    CHECK(strcmp(protocol_name(IPPROTO_UDP), "UDP") == 0, "protocol 17 is UDP");
    CHECK(strcmp(protocol_name(200), "Other") == 0, "unknown protocol is Other");
    CHECK(strcmp(ethertype_name(ETHERTYPE_ARP), "ARP") == 0, "0x0806 is ARP");
}

int main(void) {
    test_ethernet();
    test_ipv4();
    test_tcp();
    test_names();
    printf("\n%d passed, %d failed\n", passed, failed);
    return failed ? 1 : 0;
}
