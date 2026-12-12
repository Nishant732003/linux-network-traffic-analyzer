#ifndef TRAFFIC_STATS_H
#define TRAFFIC_STATS_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#define MAX_TALKERS 256

struct talker {
    uint32_t ip;            /* network byte order */
    uint64_t packets;
    uint64_t bytes;
};

struct traffic_stats {
    time_t   start_time;

    uint64_t total_packets;
    uint64_t total_bytes;

    uint64_t ipv4_packets;
    uint64_t ipv6_packets;
    uint64_t arp_packets;
    uint64_t other_l2_packets;

    uint64_t tcp_packets, tcp_bytes;
    uint64_t udp_packets, udp_bytes;
    uint64_t icmp_packets, icmp_bytes;
    uint64_t other_l4_packets;

    uint64_t tcp_syn;       /* SYN without ACK: new connection attempts */
    uint64_t tcp_synack;
    uint64_t tcp_fin;
    uint64_t tcp_rst;

    struct talker talkers[MAX_TALKERS];
    size_t   talker_count;
    uint64_t talkers_dropped;
};

void stats_init(struct traffic_stats *s);
void stats_record_packet(struct traffic_stats *s, uint32_t bytes);
void stats_record_l2(struct traffic_stats *s, uint16_t ethertype_host_order);
void stats_record_ipv4(struct traffic_stats *s, uint8_t protocol,
                       uint32_t src_ip, uint32_t bytes);
void stats_record_tcp_flags(struct traffic_stats *s, uint8_t flags);
void stats_print(const struct traffic_stats *s);

#endif
