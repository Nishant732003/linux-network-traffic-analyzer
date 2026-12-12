
#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <signal.h>

static volatile sig_atomic_t running = 1;

static void handle_sigint(int sig) {
    (void)sig;
    running = 0;
}

int main(int argc, char *argv[]) {
    char error_buffer[PCAP_ERRBUF_SIZE];

    const char *interface = argc > 1 ? argv[1] : "enp0s1";

    pcap_t *handle = pcap_open_live(
        interface,
        65535,
        1,
        1000,
        error_buffer
    );

    if (handle == NULL) {
        fprintf(stderr, "Error opening interface: %s\n", error_buffer);
        return EXIT_FAILURE;
    }

    printf("NetTrace - Network Traffic Analyzer\n");
    printf("Monitoring interface: %s\n", interface);
    printf("Press Ctrl+C to stop.\n\n");

    struct pcap_pkthdr *header;
    const u_char *packet;

    int packet_count = 0;
    int result;

signal(SIGINT, handle_sigint);

while (running) {
        result = pcap_next_ex(handle, &header, &packet);

        if (result == 1) {
            packet_count++;

            time_t timestamp = header->ts.tv_sec;
            struct tm *time_info = localtime(&timestamp);

            char time_buffer[32];
            strftime(time_buffer, sizeof(time_buffer),
                     "%H:%M:%S", time_info);

            printf("[%s.%06ld] Packet #%d | Captured: %u bytes | Original: %u bytes\n",
                   time_buffer,
                   (long)header->ts.tv_usec,
                   packet_count,
                   header->caplen,
                   header->len);
        } 
        else if (result == 0) {
            continue;
        } 
        else if (result == -1) {
            fprintf(stderr, "Capture error: %s\n", pcap_geterr(handle));
            break;
        } 
        else if (result == -2) {
            break;
        }
    }

    pcap_close(handle);

    printf("\nTotal packets captured: %d\n", packet_count);

    return EXIT_SUCCESS;
}



