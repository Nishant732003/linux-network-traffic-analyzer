#include "detection.h"
#include "packet_parser.h"
#include <stdio.h>
#include <string.h>

void detector_init(struct detector *d) {
    memset(d, 0, sizeof(*d));
}

static struct src_tracker *find_or_add(struct detector *d, uint32_t ip, time_t now) {
    for (int i = 0; i < d->count; i++) {
        if (d->src[i].ip == ip) return &d->src[i];
    }
    struct src_tracker *t;
    if (d->count < MAX_TRACKED_SRC) {
        t = &d->src[d->count++];
    } else {
        /* table full: recycle the slot with the oldest window */
        t = &d->src[0];
        for (int i = 1; i < d->count; i++) {
            if (d->src[i].window_start < t->window_start) t = &d->src[i];
        }
    }
    memset(t, 0, sizeof(*t));
    t->ip = ip;
    t->window_start = now;
    return t;
}

void detector_on_syn(struct detector *d, uint32_t src_ip, uint16_t dst_port, time_t now) {
    struct src_tracker *t = find_or_add(d, src_ip, now);

    if (now - t->window_start >= DETECT_WINDOW_SEC) {
        t->window_start = now;
        t->syn_count = 0;
        t->port_count = 0;
        t->syn_alerted = 0;
        t->scan_alerted = 0;
    }

    t->syn_count++;

    int seen = 0;
    for (uint32_t i = 0; i < t->port_count; i++) {
        if (t->ports[i] == dst_port) { seen = 1; break; }
    }
    if (!seen && t->port_count < MAX_PORTS_PER_SRC) {
        t->ports[t->port_count++] = dst_port;
    }

    char ip[16];
    format_ip(src_ip, ip, sizeof(ip));

    if (t->syn_count >= SYN_THRESHOLD && !t->syn_alerted) {
        t->syn_alerted = 1;
        d->syn_alerts++;
        printf("\n*** ALERT: possible SYN flood from %s (%u SYNs in %d s) ***\n\n",
               ip, t->syn_count, DETECT_WINDOW_SEC);
    }
    if (t->port_count >= PORT_THRESHOLD && !t->scan_alerted) {
        t->scan_alerted = 1;
        d->scan_alerts++;
        printf("\n*** ALERT: possible port scan from %s (%u distinct ports in %d s) ***\n\n",
               ip, t->port_count, DETECT_WINDOW_SEC);
    }
}
