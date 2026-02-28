#include <arpa/inet.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include <rte_memcpy.h>

#include "vaddr_fast_proto.h"

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static int bit_test(const uint8_t *bm, uint32_t i)
{
    return (bm[i / 8u] & (uint8_t)(1u << (i % 8u))) != 0;
}

static void bit_set(uint8_t *bm, uint32_t i)
{
    bm[i / 8u] |= (uint8_t)(1u << (i % 8u));
}

static uint16_t missing_ranges(const uint8_t *bm, uint32_t total_pkts, struct vfp_range *out)
{
    uint16_t n = 0;
    uint32_t i = 0;
    while (i < total_pkts && n < VFP_MAX_RANGES) {
        uint32_t s, e;
        while (i < total_pkts && bit_test(bm, i))
            i++;
        if (i >= total_pkts)
            break;
        s = i;
        e = i;
        while (i + 1 < total_pkts && !bit_test(bm, i + 1))
            i++, e = i;
        out[n].start = htonl(s);
        out[n].end = htonl(e);
        n++;
        i++;
    }
    return n;
}

int main(int argc, char **argv)
{
    const char *bind_ip = "0.0.0.0";
    int port = 41110;
    int fd;
    struct sockaddr_in sa, peer;
    socklen_t peer_len = sizeof(peer);
    uint8_t pkt[VFP_PKT_SIZE];
    struct vfp_hdr *h = (struct vfp_hdr *)pkt;
    uint8_t *bitmap = NULL;
    uint8_t *region = NULL;
    uint32_t total_pkts = 0;
    uint32_t total_bytes = 0;
    uint32_t total_wire_bytes = 0;
    uint32_t got_pkts = 0;
    uint64_t vaddr_base = 0;
    uint32_t sid = 0;
    double t0 = 0, done_t = 0, last_nack = 0;
    int completed = 0;

    if (argc > 1)
        bind_ip = argv[1];
    if (argc > 2)
        port = atoi(argv[2]);

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, bind_ip, &sa.sin_addr) != 1) {
        close(fd);
        return 2;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind");
        close(fd);
        return 3;
    }
    {
        int rcvbuf = 64 * 1024 * 1024;
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    }

    printf("vaddr_fast_rx listen %s:%d\n", bind_ip, port);
    for (;;) {
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        if (poll(&pfd, 1, 2) > 0) {
            ssize_t n = recvfrom(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&peer, &peer_len);
            if (n < (ssize_t)sizeof(struct vfp_hdr))
                continue;
            if (ntohl(h->magic) != VFP_MAGIC || h->version != VFP_VERSION)
                continue;
            if (h->type == VFP_DATA) {
                uint32_t seq = ntohl(h->seq);
                uint64_t vaddr = be64toh(h->vaddr);
                if (sid == 0) {
                    sid = ntohl(h->session_id);
                    total_pkts = ntohl(h->total_pkts);
                    total_bytes = ntohl(h->total_bytes);
                    total_wire_bytes = total_pkts * VFP_PAYLOAD;
                    vaddr_base = be64toh(h->vaddr_base);
                    bitmap = (uint8_t *)calloc(1, (total_pkts + 7u) / 8u);
                    region = (uint8_t *)malloc(total_wire_bytes);
                    if (!bitmap || !region) {
                        close(fd);
                        return 4;
                    }
                    t0 = now_sec();
                }
                if (seq >= total_pkts || bit_test(bitmap, seq))
                    continue;
                if (vaddr < vaddr_base)
                    continue;
                {
                    uint64_t off = vaddr - vaddr_base;
                    if (off + VFP_PAYLOAD > total_wire_bytes)
                        continue;
                    rte_memcpy(region + off, pkt + VFP_HDR, VFP_PAYLOAD);
                }
                bit_set(bitmap, seq);
                got_pkts++;
            } else if (h->type == VFP_FIN) {
                uint8_t out[VFP_PKT_SIZE];
                struct vfp_hdr *oh = (struct vfp_hdr *)out;
                memset(out, 0, sizeof(out));
                oh->magic = htonl(VFP_MAGIC);
                oh->version = VFP_VERSION;
                oh->type = (total_pkts > 0 && got_pkts == total_pkts) ? VFP_FINACK : VFP_NACK;
                oh->session_id = h->session_id;
                oh->total_pkts = h->total_pkts;
                oh->total_bytes = h->total_bytes;
                oh->vaddr_base = h->vaddr_base;
                if (oh->type == VFP_NACK)
                    oh->range_nr = htons(missing_ranges(bitmap, total_pkts, oh->ranges));
                sendto(fd, out, sizeof(out), 0, (struct sockaddr *)&peer, peer_len);
            }
        }

        if (total_pkts == 0)
            continue;
        if (!completed && got_pkts == total_pkts) {
            double dt = now_sec() - t0;
            double gbps = (double)total_bytes * 8.0 / dt / 1e9;
            printf("vaddr_fast_rx done bytes=%u pkts=%u time=%.6f throughput=%.3f Gbps\n",
                   total_bytes, total_pkts, dt, gbps);
            fflush(stdout);
            completed = 1;
            done_t = now_sec();
        }
        if (completed && now_sec() - done_t > 1.0)
            break;
        if (!completed && now_sec() - last_nack >= 0.005) {
            uint8_t out[VFP_PKT_SIZE];
            struct vfp_hdr *oh = (struct vfp_hdr *)out;
            if (sid != 0) {
                memset(out, 0, sizeof(out));
                oh->magic = htonl(VFP_MAGIC);
                oh->version = VFP_VERSION;
                oh->type = VFP_NACK;
                oh->session_id = htonl(sid);
                oh->total_pkts = htonl(total_pkts);
                oh->total_bytes = htonl(total_bytes);
                oh->vaddr_base = htobe64(vaddr_base);
                oh->range_nr = htons(missing_ranges(bitmap, total_pkts, oh->ranges));
                sendto(fd, out, sizeof(out), 0, (struct sockaddr *)&peer, peer_len);
            }
            last_nack = now_sec();
        }
    }

    free(bitmap);
    free(region);
    close(fd);
    return 0;
}
