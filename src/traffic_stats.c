#include "traffic_stats.h"
#include "packet_parser.h"
#include <stdio.h>
#include <string.h>

void stats_init(struct traffic_stats *s) {
    memset(s, 0, sizeof(*s));
    s->start_time = time(NULL);
}

void stats_record_packet(struct traffic_stats *s, uint32_t bytes) {
    s->total_packets++;
    s->total_bytes += bytes;
}

void stats_record_l2(struct traffic_stats *s, uint16_t t) {
    switch (t) {
        case ETHERTYPE_IPV4: s->ipv4_packets++;     break;
        case ETHERTYPE_IPV6: s->ipv6_packets++;     break;
        case ETHERTYPE_ARP:  s->arp_packets++;      break;
        default:             s->other_l2_packets++; break;
    }
}

static void record_talker(struct traffic_stats *s, uint32_t ip, uint32_t bytes) {
    for (size_t i = 0; i < s->talker_count; i++) {
        if (s->talkers[i].ip == ip) {
            s->talkers[i].packets++;
            s->talkers[i].bytes += bytes;
            return;
        }
    }
    if (s->talker_count < MAX_TALKERS) {
        struct talker *t = &s->talkers[s->talker_count++];
        t->ip = ip;
        t->packets = 1;
        t->bytes = bytes;
    } else {
        s->talkers_dropped++;
    }
}

void stats_record_ipv4(struct traffic_stats *s, uint8_t protocol,
                       uint32_t src_ip, uint32_t bytes) {
    switch (protocol) {
        case IPPROTO_TCP:
            s->tcp_packets++;  s->tcp_bytes += bytes;  break;
        case IPPROTO_UDP:
            s->udp_packets++;  s->udp_bytes += bytes;  break;
        case IPPROTO_ICMP:
            s->icmp_packets++; s->icmp_bytes += bytes; break;
        default:
            s->other_l4_packets++;                     break;
    }
    record_talker(s, src_ip, bytes);
}

void stats_record_tcp_flags(struct traffic_stats *s, uint8_t flags) {
    int syn = (flags & TCP_SYN) != 0;
    int ack = (flags & TCP_ACK) != 0;

    if (syn && !ack) s->tcp_syn++;
    if (syn && ack)  s->tcp_synack++;
    if (flags & TCP_FIN) s->tcp_fin++;
    if (flags & TCP_RST) s->tcp_rst++;
}

static double pct(uint64_t part, uint64_t whole) {
    return whole ? (100.0 * (double)part / (double)whole) : 0.0;
}

void stats_print(const struct traffic_stats *s) {
    long secs = (long)(time(NULL) - s->start_time);
    if (secs < 1) secs = 1;

    printf("\n==================== NetTrace Summary ====================\n");
    printf("Duration        : %ld s\n", secs);
    printf("Total packets   : %llu (%.1f pkt/s)\n",
           (unsigned long long)s->total_packets,
           (double)s->total_packets / (double)secs);
    printf("Total bytes     : %llu (%.1f KB/s)\n",
           (unsigned long long)s->total_bytes,
           (double)s->total_bytes / 1024.0 / (double)secs);

    printf("\nLink layer\n");
    printf("  IPv4 %-8llu IPv6 %-8llu ARP %-8llu Other %llu\n",
           (unsigned long long)s->ipv4_packets,
           (unsigned long long)s->ipv6_packets,
           (unsigned long long)s->arp_packets,
           (unsigned long long)s->other_l2_packets);

    printf("\nTransport layer (IPv4)\n");
    printf("  %-6s %10s %7s %12s\n", "Proto", "Packets", "Share", "Bytes");
    printf("  %-6s %10llu %6.1f%% %12llu\n", "TCP",
           (unsigned long long)s->tcp_packets,
           pct(s->tcp_packets, s->ipv4_packets),
           (unsigned long long)s->tcp_bytes);
    printf("  %-6s %10llu %6.1f%% %12llu\n", "UDP",
           (unsigned long long)s->udp_packets,
           pct(s->udp_packets, s->ipv4_packets),
           (unsigned long long)s->udp_bytes);
    printf("  %-6s %10llu %6.1f%% %12llu\n", "ICMP",
           (unsigned long long)s->icmp_packets,
           pct(s->icmp_packets, s->ipv4_packets),
           (unsigned long long)s->icmp_bytes);
    printf("  %-6s %10llu %6.1f%% %12s\n", "Other",
           (unsigned long long)s->other_l4_packets,
           pct(s->other_l4_packets, s->ipv4_packets), "-");

    printf("\nTCP flags\n");
    printf("  SYN %llu | SYN-ACK %llu | FIN %llu | RST %llu\n",
           (unsigned long long)s->tcp_syn,
           (unsigned long long)s->tcp_synack,
           (unsigned long long)s->tcp_fin,
           (unsigned long long)s->tcp_rst);

    printf("\nTop source IPs (by packets)\n");
    int printed[MAX_TALKERS] = {0};
    size_t top = s->talker_count < 5 ? s->talker_count : 5;

    for (size_t n = 0; n < top; n++) {
        size_t best = MAX_TALKERS;
        for (size_t i = 0; i < s->talker_count; i++) {
            if (printed[i]) continue;
            if (best == MAX_TALKERS ||
                s->talkers[i].packets > s->talkers[best].packets) {
                best = i;
            }
        }
        if (best == MAX_TALKERS) break;
        printed[best] = 1;

        char ip[16];
        format_ip(s->talkers[best].ip, ip, sizeof(ip));
        printf("  %-16s %8llu pkts %10llu bytes\n", ip,
               (unsigned long long)s->talkers[best].packets,
               (unsigned long long)s->talkers[best].bytes);
    }
    if (s->talkers_dropped) {
        printf("  (%llu packets from untracked IPs: table full)\n",
               (unsigned long long)s->talkers_dropped);
    }
    printf("==========================================================\n");
}
