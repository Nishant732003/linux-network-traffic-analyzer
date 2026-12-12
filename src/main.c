#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <signal.h>
#include <arpa/inet.h>
#include "packet_parser.h"
#include "traffic_stats.h"
#include "detection.h"

static volatile sig_atomic_t running = 1;

static void handle_sigint(int sig) {
    (void)sig;
    running = 0;
}

int main(int argc, char *argv[]) {
    char error_buffer[PCAP_ERRBUF_SIZE];
    const char *interface = argc > 1 ? argv[1] : "enp0s1";

    pcap_t *handle = pcap_open_live(interface, 65535, 1, 1000, error_buffer);
    if (handle == NULL) {
        fprintf(stderr, "Error opening interface: %s\n", error_buffer);
        return EXIT_FAILURE;
    }

    struct bpf_program fp;
    if (pcap_compile(handle, &fp, "not port 22", 1, PCAP_NETMASK_UNKNOWN) == -1 ||
        pcap_setfilter(handle, &fp) == -1) {
        fprintf(stderr, "Filter error: %s\n", pcap_geterr(handle));
        pcap_close(handle);
        return EXIT_FAILURE;
    }
    pcap_freecode(&fp);

    printf("NetTrace - Network Traffic Analyzer\n");
    printf("Monitoring interface: %s\n", interface);
    printf("Press Ctrl+C to stop.\n\n");

    signal(SIGINT, handle_sigint);

    struct traffic_stats stats;
    stats_init(&stats);
    struct detector det;
    detector_init(&det);

    struct pcap_pkthdr *header;
    const u_char *packet;
    int packet_count = 0;
    int result;

    while (running) {
        result = pcap_next_ex(handle, &header, &packet);

        if (result == 1) {
            packet_count++;
            stats_record_packet(&stats, header->len);

            time_t timestamp = header->ts.tv_sec;
            struct tm *time_info = localtime(&timestamp);

            char time_buffer[32];
            strftime(time_buffer, sizeof(time_buffer), "%H:%M:%S", time_info);

            const struct ethernet_header *eth;
            if (parse_ethernet(packet, header->caplen, &eth) == 0) {
                uint16_t type = ntohs(eth->ethertype);
                stats_record_l2(&stats, type);

                if (type == ETHERTYPE_IPV4) {
                    const struct ipv4_header *ip;
                    size_t ip_hlen;
                    const uint8_t *ip_data = packet + sizeof(struct ethernet_header);
                    size_t ip_len = header->caplen - sizeof(struct ethernet_header);

                    if (parse_ipv4(ip_data, ip_len, &ip, &ip_hlen) == 0) {
                        stats_record_ipv4(&stats, ip->protocol, ip->src_ip, header->len);

                        char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
                        format_ip(ip->src_ip, src, sizeof(src));
                        format_ip(ip->dst_ip, dst, sizeof(dst));

                        const uint8_t *l4 = ip_data + ip_hlen;
                        size_t l4_len = ip_len - ip_hlen;
                        const char *proto = protocol_name(ip->protocol);

                        if (ip->protocol == IPPROTO_TCP) {
                            const struct tcp_header *tcp;
                            if (parse_tcp(l4, l4_len, &tcp) == 0) {
                                stats_record_tcp_flags(&stats, tcp->flags);
                                if ((tcp->flags & TCP_SYN) && !(tcp->flags & TCP_ACK))
                                    detector_on_syn(&det, ip->src_ip, ntohs(tcp->dst_port), header->ts.tv_sec);
                                char flags[8];
                                format_tcp_flags(tcp->flags, flags, sizeof(flags));
                                printf("[%s.%06ld] #%d | %s:%u -> %s:%u | TCP [%s] | TTL %u | %u bytes\n",
                                       time_buffer, (long)header->ts.tv_usec, packet_count,
                                       src, ntohs(tcp->src_port), dst, ntohs(tcp->dst_port),
                                       flags, ip->ttl, header->caplen);
                            }
                        } else if (ip->protocol == IPPROTO_UDP) {
                            const struct udp_header *udp;
                            if (parse_udp(l4, l4_len, &udp) == 0) {
                                printf("[%s.%06ld] #%d | %s:%u -> %s:%u | UDP | TTL %u | %u bytes\n",
                                       time_buffer, (long)header->ts.tv_usec, packet_count,
                                       src, ntohs(udp->src_port), dst, ntohs(udp->dst_port),
                                       ip->ttl, header->caplen);
                            }
                        } else {
                            printf("[%s.%06ld] #%d | %s -> %s | %s | TTL %u | %u bytes\n",
                                   time_buffer, (long)header->ts.tv_usec, packet_count,
                                   src, dst, proto, ip->ttl, header->caplen);
                        }
                    }
                } else {
                    printf("[%s.%06ld] #%d | non-IPv4 (0x%04x %s) | %u bytes\n",
                           time_buffer, (long)header->ts.tv_usec, packet_count,
                           type, ethertype_name(type), header->caplen);
                }
            }
        } else if (result == 0) {
            continue;
        } else if (result == -1) {
            fprintf(stderr, "Capture error: %s\n", pcap_geterr(handle));
            break;
        } else if (result == -2) {
            break;
        }
    }

    pcap_close(handle);
    stats_print(&stats);
    return EXIT_SUCCESS;
}
