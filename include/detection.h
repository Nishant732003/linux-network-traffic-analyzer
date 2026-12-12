#ifndef DETECTION_H
#define DETECTION_H

#include <stdint.h>
#include <time.h>

#define MAX_TRACKED_SRC   128
#define MAX_PORTS_PER_SRC 64
#define DETECT_WINDOW_SEC 10
#define SYN_THRESHOLD     20   /* SYNs per window from one source */
#define PORT_THRESHOLD    10   /* distinct dst ports per window */

struct src_tracker {
    uint32_t ip;
    time_t   window_start;
    uint32_t syn_count;
    uint16_t ports[MAX_PORTS_PER_SRC];
    uint32_t port_count;
    int      syn_alerted;
    int      scan_alerted;
};

struct detector {
    struct src_tracker src[MAX_TRACKED_SRC];
    int count;
    uint64_t syn_alerts;
    uint64_t scan_alerts;
};

void detector_init(struct detector *d);
/* Call for every SYN-only packet. Prints an alert when a threshold is crossed. */
void detector_on_syn(struct detector *d, uint32_t src_ip, uint16_t dst_port, time_t now);

#endif
