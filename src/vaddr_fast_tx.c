#include <arpa/inet.h>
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

static void fill_payload(uint8_t *p, uint32_t seq)
{
    uint32_t base = seq * VFP_PAYLOAD;
    for (uint32_t i = 0; i < VFP_PAYLOAD; i++)
        p[i] = (uint8_t)((base + i) & 0xffu);
}

static int send_data_pkt(int fd, const struct sockaddr_in *peer, socklen_t peer_len,
                         uint32_t sid, uint32_t seq, uint32_t total_pkts,
                         uint32_t total_bytes, uint64_t vaddr_base)
{
    uint8_t pkt[VFP_PKT_SIZE];
    struct vfp_hdr *h = (struct vfp_hdr *)pkt;
    memset(pkt, 0, sizeof(pkt));
    h->magic = htonl(VFP_MAGIC);
    h->version = VFP_VERSION;
    h->type = VFP_DATA;
    h->session_id = htonl(sid);
    h->seq = htonl(seq);
    h->total_pkts = htonl(total_pkts);
    h->total_bytes = htonl(total_bytes);
    h->vaddr_base = htobe64(vaddr_base);
    h->vaddr = htobe64(vaddr_base + (uint64_t)seq * VFP_PAYLOAD);
    fill_payload(pkt + VFP_HDR, seq);
    return sendto(fd, pkt, sizeof(pkt), 0, (const struct sockaddr *)peer, peer_len) == (ssize_t)sizeof(pkt) ? 0 : -1;
}

int main(int argc, char **argv)
{
    const char *peer_ip = "172.17.0.12";
    int port = 41110;
    uint32_t total_bytes = 64u * 1024u * 1024u;
    uint64_t vaddr_base = 0x10000000ull;
    int fd;
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    uint32_t total_pkts, sid;
    uint8_t in[VFP_PKT_SIZE];
    struct vfp_hdr *ih = (struct vfp_hdr *)in;
    double t0;

    if (argc > 1)
        peer_ip = argv[1];
    if (argc > 2)
        port = atoi(argv[2]);
    if (argc > 3)
        total_bytes = (uint32_t)strtoul(argv[3], NULL, 10);

    total_pkts = (total_bytes + VFP_PAYLOAD - 1u) / VFP_PAYLOAD;
    sid = ((uint32_t)getpid() ^ (uint32_t)time(NULL) ^ 0x55aa33u);
    if (sid == 0)
        sid = 1;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    {
        int sndbuf = 64 * 1024 * 1024;
        (void)setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    }
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, peer_ip, &peer.sin_addr) != 1) {
        close(fd);
        return 2;
    }

    t0 = now_sec();
    for (uint32_t seq = 0; seq < total_pkts; seq++) {
        if (send_data_pkt(fd, &peer, peer_len, sid, seq, total_pkts, total_bytes, vaddr_base) != 0) {
            close(fd);
            return 3;
        }
    }

    for (;;) {
        uint8_t fin[VFP_PKT_SIZE];
        struct vfp_hdr *fh = (struct vfp_hdr *)fin;
        struct pollfd pfd = {.fd = fd, .events = POLLIN};
        memset(fin, 0, sizeof(fin));
        fh->magic = htonl(VFP_MAGIC);
        fh->version = VFP_VERSION;
        fh->type = VFP_FIN;
        fh->session_id = htonl(sid);
        fh->total_pkts = htonl(total_pkts);
        fh->total_bytes = htonl(total_bytes);
        fh->vaddr_base = htobe64(vaddr_base);
        sendto(fd, fin, sizeof(fin), 0, (const struct sockaddr *)&peer, peer_len);

        if (poll(&pfd, 1, 20) <= 0)
            continue;
        ssize_t n = recvfrom(fd, in, sizeof(in), 0, NULL, NULL);
        if (n < (ssize_t)sizeof(struct vfp_hdr))
            continue;
        if (ntohl(ih->magic) != VFP_MAGIC || ih->version != VFP_VERSION)
            continue;
        if (ntohl(ih->session_id) != sid)
            continue;
        if (ih->type == VFP_FINACK) {
            break;
        } else if (ih->type == VFP_NACK) {
            uint16_t nr = ntohs(ih->range_nr);
            for (uint16_t i = 0; i < nr && i < VFP_MAX_RANGES; i++) {
                uint32_t s = ntohl(ih->ranges[i].start);
                uint32_t e = ntohl(ih->ranges[i].end);
                if (e < s)
                    continue;
                for (uint32_t seq = s; seq <= e && seq < total_pkts; seq++) {
                    if (send_data_pkt(fd, &peer, peer_len, sid, seq, total_pkts, total_bytes, vaddr_base) != 0) {
                        close(fd);
                        return 4;
                    }
                }
            }
        }
    }

    {
        double dt = now_sec() - t0;
        double gbps = (double)total_bytes * 8.0 / dt / 1e9;
        printf("vaddr_fast_tx bytes=%u pkts=%u time=%.6f throughput=%.3f Gbps\n",
               total_bytes, total_pkts, dt, gbps);
    }
    close(fd);
    return 0;
}
