/* Replay one loss response through picoquic's own CUBIC code. No sockets and no network.
 * The picoquic files are included so that their static functions can be called.
 *
 * Input, one case per line: label, window before the loss in bytes, packet size at the loss,
 * packets in the window at the previous loss, and 1 to keep the packet size constant.
 * Output: label, number of reductions, window after the response in bytes. */
#include <inttypes.h>
#include <stdio.h>
#include "cubic.c"
#include "loss_recovery.c"

#define LARGE_PACKET 1440
#define RTT_US 150000
#define LOSSES 32

/* Called by the code under test, with no effect on the window. */
void picoquic_log_app_message(picoquic_cnx_t *c, const char *fmt, ...) {}
void picoquic_update_pacing_data(picoquic_path_t *path, int slow_start) {}

int main(void)
{
    char label[80];
    int before, packet_size, constant;
    double previous_packets;
    while (scanf("%79s %d %d %lf %d", label, &before, &packet_size, &previous_packets, &constant) == 5) {
        const uint64_t now = 9999999;
        picoquic_cnx_t c = {0};
        picoquic_path_t p = {0};
        picoquic_tuple_t t = {0};
        picoquic_cubic_state_t cubic = {0};
        c.path = (picoquic_path_t *[]){&p};
        c.cnx_state = picoquic_state_ready;
        c.pkt_ctx[picoquic_packet_context_application].send_sequence = 9999;
        p.cnx = &c;
        p.first_tuple = &t;
        p.smoothed_rtt = RTT_US;
        p.last_time_acked_data_frame_sent = now - RTT_US;
        p.send_mtu = packet_size;
        p.congestion_alg_state = &cubic;
        cubic_reset(&cubic, &p, 0);
        cubic.alg_state = picoquic_cubic_alg_congestion_avoidance;
        cubic.W_last_max = previous_packets;
        p.cwin = before;

        /* A burst of lost large packets, then one acknowledgment. */
        picoquic_packet_t lost = {0};
        lost.send_path = &p;
        lost.pc = picoquic_packet_context_application;
        lost.length = LARGE_PACKET - 16;
        lost.checksum_overhead = 16;
        int reductions = 0;
        for (int i = 1; i <= LOSSES; i++) {
            lost.sequence_number = 2000 + i;
            if (!constant) picoquic_check_path_mtu_on_losses(&c, &lost, 0);
            picoquic_per_ack_state_t loss = {0};
            loss.lost_packet_number = lost.sequence_number;
            uint64_t previous = p.cwin;
            cubic_notify(&c, &p, picoquic_congestion_notification_repeat, &loss, now);
            if (p.cwin != previous) reductions++;
        }
        picoquic_per_ack_state_t ack = {0};
        ack.nb_bytes_acknowledged = LARGE_PACKET;
        cubic_notify(&c, &p, picoquic_congestion_notification_acknowledgement, &ack, now);
        printf("%s,%d,%" PRIu64 "\n", label, reductions, p.cwin);
    }
    return ferror(stdin);
}
