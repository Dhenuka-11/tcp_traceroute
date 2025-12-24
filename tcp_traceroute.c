#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/ip_icmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define DEF_HOP_LIMIT 30
#define DEF_TARGET_PORT 80
#define PROBES_EACH_HOP 3
#define RX_BUFFER_SIZE 4096
#define WAIT_TIMEOUT 2

/* Standard IP checksum */
unsigned short calc_ip_checksum(void *buf, int length) {
    unsigned int sum = 0;
    unsigned short *ptr = buf;

    while (length > 1) {
        sum += *ptr++;
        length -= 2;
    }

    if (length == 1) {
        sum += *(unsigned char*)ptr;
    }

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    return (unsigned short)(~sum);
}

/* TCP checksum with pseudo-header */
unsigned short calc_tcp_checksum(struct iphdr *ip, struct tcphdr *tcp) {
    struct {
        uint32_t src;
        uint32_t dst;
        uint8_t zero;
        uint8_t proto;
        uint16_t length;
    } pseudo_hdr;

    int tcp_size = ntohs(ip->tot_len) - (ip->ihl * 4);
    int pseudo_len = sizeof(pseudo_hdr);
    int final_len = pseudo_len + tcp_size;

    unsigned char *tmp = malloc(final_len);
    if (!tmp) return 0;

    pseudo_hdr.src = ip->saddr;
    pseudo_hdr.dst = ip->daddr;
    pseudo_hdr.zero = 0;
    pseudo_hdr.proto = IPPROTO_TCP;
    pseudo_hdr.length = htons(tcp_size);

    memcpy(tmp, &pseudo_hdr, pseudo_len);
    memcpy(tmp + pseudo_len, tcp, tcp_size);

    unsigned short cs = calc_ip_checksum(tmp, final_len);
    free(tmp);

    return cs;
}

/* Build a complete IP+TCP SYN packet */
int craft_syn_probe(
    unsigned char *buffer,
    int buf_len,
    struct in_addr local_addr,
    struct in_addr dest_addr,
    uint16_t local_port,
    uint16_t target_port,
    uint32_t seqnum,
    int hop_ttl
) {
    if (buf_len < (int)(sizeof(struct iphdr) + sizeof(struct tcphdr)))
        return -1;

    memset(buffer, 0, buf_len);

    struct iphdr *ip = (struct iphdr*)buffer;
    struct tcphdr *tcp = (struct tcphdr*)(buffer + sizeof(struct iphdr));

    /* IP layer */
    ip->ihl = 5;
    ip->version = 4;
    ip->tos = 0;
    ip->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
    ip->id = htons(rand() & 0xFFFF);
    ip->frag_off = 0;
    ip->ttl = hop_ttl;
    ip->protocol = IPPROTO_TCP;
    ip->saddr = local_addr.s_addr;
    ip->daddr = dest_addr.s_addr;
    ip->check = 0;
    ip->check = calc_ip_checksum(ip, ip->ihl * 4);

    /* TCP layer */
    tcp->source = htons(local_port);
    tcp->dest = htons(target_port);
    tcp->seq = htonl(seqnum);
    tcp->ack_seq = 0;
    tcp->doff = 5;
    tcp->syn = 1;
    tcp->window = htons(65535);
    tcp->check = 0;
    tcp->urg_ptr = 0;

    tcp->check = calc_tcp_checksum(ip, tcp);

    return sizeof(struct iphdr) + sizeof(struct tcphdr);
}

/* Determine local outgoing interface IP for given remote destination */
int resolve_local_outgoing_ip(const char *remote, struct in_addr *local_out) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) return -1;

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(53);

    if (inet_aton(remote, &addr.sin_addr) == 0) {
        close(sock);
        return -1;
    }

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(sock);
        return -1;
    }

    struct sockaddr_in name;
    socklen_t name_len = sizeof(name);

    if (getsockname(sock, (struct sockaddr *)&name, &name_len) < 0) {
        close(sock);
        return -1;
    }

    *local_out = name.sin_addr;
    close(sock);

    return 0;
}

/* Reverse DNS lookup */
const char *lookup_hostname(uint32_t raw_ip) {
    static char buf[256];
    struct sockaddr_in sa;

    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = raw_ip;

    if (getnameinfo((struct sockaddr*)&sa, sizeof(sa),
        buf, sizeof(buf), NULL, 0, 0) == 0) {
        return buf;
    }

    snprintf(buf, sizeof(buf), "%s", inet_ntoa(sa.sin_addr));
    return buf;
}

/* Command-line help */
void print_usage(const char *p) {
    fprintf(stderr, "Usage: %s [-m MAX_HOPS] [-p TARGET_PORT] -t HOST\n", p);
    exit(1);
}

int main(int argc, char **argv) {
    int hop_limit = DEF_HOP_LIMIT;
    int target_port = DEF_TARGET_PORT;
    char *target_host = NULL;

    int opt;
    while ((opt = getopt(argc, argv, "m:p:t:h")) != -1) {
        switch (opt) {
            case 'm': hop_limit = atoi(optarg); break;
            case 'p': target_port = atoi(optarg); break;
            case 't': target_host = optarg; break;
            default: print_usage(argv[0]);
        }
    }

    if (!target_host) print_usage(argv[0]);

    srand(time(NULL) ^ getpid());

    /* DNS resolve */
    struct addrinfo hints, *ai;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;

    if (getaddrinfo(target_host, NULL, &hints, &ai) != 0) {
        perror("getaddrinfo");
        return 1;
    }

    struct sockaddr_in *dest = (struct sockaddr_in *)ai->ai_addr;

    char dst_ip_string[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(dest->sin_addr), dst_ip_string, sizeof(dst_ip_string));

    printf("TCP traceroute to %s (%s), max %d hops, port %d\n",
           target_host, dst_ip_string, hop_limit, target_port);

    /* Get local IP used to reach this target */
    struct in_addr my_ip;
    if (resolve_local_outgoing_ip(dst_ip_string, &my_ip) != 0) {
        fprintf(stderr, "Warning: unable to identify local outbound IP\n");
        my_ip.s_addr = INADDR_ANY;
    }

    /* Raw sockets */
    int tx_sock = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (tx_sock < 0) { perror("send socket"); return 1; }

    int yes = 1;
    if (setsockopt(tx_sock, IPPROTO_IP, IP_HDRINCL, &yes, sizeof(yes)) < 0) {
        perror("IP_HDRINCL");
        return 1;
    }

    int icmp_sock = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (icmp_sock < 0) { perror("ICMP socket"); return 1; }

    int tcp_rx_sock = socket(AF_INET, SOCK_RAW, IPPROTO_TCP);
    if (tcp_rx_sock < 0) { perror("TCP recv socket"); return 1; }

    struct sockaddr_in sendto_addr;
    memset(&sendto_addr, 0, sizeof(sendto_addr));
    sendto_addr.sin_family = AF_INET;
    sendto_addr.sin_addr = dest->sin_addr;

    uint16_t base_port = 40000 + (rand() % 10000);
    uint32_t base_seq = rand();

    int reached = 0;

    for (int ttl = 1; ttl <= hop_limit && !reached; ttl++) {

        printf("%2d  ", ttl);
        fflush(stdout);

        char hop_host[PROBES_EACH_HOP][256];
        char hop_ip[PROBES_EACH_HOP][INET_ADDRSTRLEN];
        double hop_rtt[PROBES_EACH_HOP];
        int hop_ok[PROBES_EACH_HOP];

        memset(hop_host, 0, sizeof(hop_host));
        memset(hop_ip, 0, sizeof(hop_ip));
        memset(hop_rtt, -1, sizeof(hop_rtt));
        memset(hop_ok, 0, sizeof(hop_ok));

        for (int p = 0; p < PROBES_EACH_HOP; p++) {

            unsigned char packet[4096];
            uint16_t sport = base_port + ttl * PROBES_EACH_HOP + p;
            uint32_t seq = base_seq + ttl * 100 + p;

            int plen = craft_syn_probe(packet, sizeof(packet),
                                       my_ip, dest->sin_addr,
                                       sport, target_port, seq, ttl);

            if (plen < 0) {
                fprintf(stderr, "Failed to craft packet\n");
                continue;
            }

            struct timeval t_start, t_end;
            gettimeofday(&t_start, NULL);

            if (sendto(tx_sock, packet, plen, 0,
                       (struct sockaddr *)&sendto_addr,
                       sizeof(sendto_addr)) < 0) {
                perror("sendto");
                continue;
            }

            /* Wait for ICMP or TCP reply */
            fd_set rfds;
            int maxfd = (icmp_sock > tcp_rx_sock ? icmp_sock : tcp_rx_sock) + 1;

            struct timeval to;
            to.tv_sec = WAIT_TIMEOUT;
            to.tv_usec = 0;

            int answered = 0;

            while (!answered) {

                FD_ZERO(&rfds);
                FD_SET(icmp_sock, &rfds);
                FD_SET(tcp_rx_sock, &rfds);

                int rv = select(maxfd, &rfds, NULL, NULL, &to);

                if (rv < 0) {
                    if (errno == EINTR) continue;
                    perror("select");
                    break;
                }

                if (rv == 0) break; /* timeout */

                /* ICMP processing */
                if (FD_ISSET(icmp_sock, &rfds)) {
                    char rbuf[RX_BUFFER_SIZE];
                    ssize_t r = recvfrom(icmp_sock, rbuf, sizeof(rbuf), 0, NULL, NULL);
                    if (r <= 0) continue;

                    struct iphdr *outer_ip = (struct iphdr*)rbuf;
                    int ohl = outer_ip->ihl * 4;

                    if (r < ohl + (int)sizeof(struct icmphdr)) continue;

                    struct icmphdr *icmp = (struct icmphdr*)(rbuf + ohl);

                    if (icmp->type == ICMP_TIME_EXCEEDED || icmp->type == ICMP_DEST_UNREACH) {

                        unsigned char *inner = (unsigned char*)rbuf + ohl + sizeof(struct icmphdr);
                        struct iphdr *inner_ip = (struct iphdr*)inner;

                        int inner_hl = inner_ip->ihl * 4;

                        if (inner_ip->protocol == IPPROTO_TCP &&
                            r >= ohl + sizeof(struct icmphdr) + inner_hl + 4) {

                            unsigned char *inner_tcp = inner + inner_hl;

                            uint16_t orig_sport, orig_dport;
                            memcpy(&orig_sport, inner_tcp, 2);
                            memcpy(&orig_dport, inner_tcp + 2, 2);

                            orig_sport = ntohs(orig_sport);
                            orig_dport = ntohs(orig_dport);

                            if (orig_sport == sport && orig_dport == target_port) {
                                gettimeofday(&t_end, NULL);

                                hop_ok[p] = 1;
                                hop_rtt[p] = (t_end.tv_sec - t_start.tv_sec) * 1000.0 +
                                             (t_end.tv_usec - t_start.tv_usec) / 1000.0;

                                const char *hname = lookup_hostname(outer_ip->saddr);
                                strncpy(hop_host[p], hname, sizeof(hop_host[p]) - 1);

                                inet_ntop(AF_INET, &outer_ip->saddr,
                                          hop_ip[p], sizeof(hop_ip[p]));
                                answered = 1;
                            }
                        }
                    }
                }

                /* TCP reply processing */
                if (!answered && FD_ISSET(tcp_rx_sock, &rfds)) {

                    char rbuf[RX_BUFFER_SIZE];
                    ssize_t r = recvfrom(tcp_rx_sock, rbuf, sizeof(rbuf), 0, NULL, NULL);
                    if (r <= 0) continue;

                    struct iphdr *ip = (struct iphdr*)rbuf;
                    int ip_hl = ip->ihl * 4;

                    if (r < ip_hl + (int)sizeof(struct tcphdr)) continue;

                    struct tcphdr *tcp = (struct tcphdr*)(rbuf + ip_hl);

                    uint16_t srcp = ntohs(tcp->source);
                    uint16_t dstp = ntohs(tcp->dest);

                    if (srcp == target_port && dstp == sport) {

                        gettimeofday(&t_end, NULL);

                        hop_ok[p] = 1;
                        hop_rtt[p] = (t_end.tv_sec - t_start.tv_sec) * 1000.0 +
                                     (t_end.tv_usec - t_start.tv_usec) / 1000.0;

                        const char *hname = lookup_hostname(ip->saddr);
                        strncpy(hop_host[p], hname, sizeof(hop_host[p]) - 1);
                        inet_ntop(AF_INET, &ip->saddr, hop_ip[p], sizeof(hop_ip[p]));

                        int synack = (tcp->syn && tcp->ack);
                        int rst_final = (tcp->rst && tcp->ack) || (tcp->rst && !tcp->syn);

                        if ((synack || rst_final) &&
                            ip->saddr == dest->sin_addr.s_addr) {
                            reached = 1;
                        }

                        answered = 1;
                    }
                }
            }

            usleep(200000); /* Slow down between probes */
        }

        /* Output printing logic */
        int good = 0;
        for (int i = 0; i < PROBES_EACH_HOP; i++) if (hop_ok[i]) good = 1;

        if (!good) {
            printf("* * *\n");
            continue;
        }

        int baseline = -1;
        for (int i = 0; i < PROBES_EACH_HOP; i++)
            if (hop_ok[i]) { baseline = i; break; }

        int uniform = 1;
        for (int i = 0; i < PROBES_EACH_HOP; i++) {
            if (!hop_ok[i]) { uniform = 0; break; }
            if (strcmp(hop_ip[baseline], hop_ip[i]) != 0) { uniform = 0; break; }
        }

        if (uniform && baseline != -1) {
            printf("%s (%s) ", hop_host[baseline], hop_ip[baseline]);
            for (int i = 0; i < PROBES_EACH_HOP; i++) {
                if (hop_ok[i]) printf("%.3f ms ", hop_rtt[i]);
                else printf("* ");
            }
            printf("\n");
        } else {
            for (int i = 0; i < PROBES_EACH_HOP; i++) {
                if (hop_ok[i])
                    printf("%s (%s) %.3f ms  ", hop_host[i], hop_ip[i], hop_rtt[i]);
                else
                    printf("* ");
            }
            printf("\n");
        }
    }

    close(tx_sock);
    close(icmp_sock);
    close(tcp_rx_sock);
    freeaddrinfo(ai);

    return 0;
}
