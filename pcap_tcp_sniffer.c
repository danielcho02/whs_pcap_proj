#define _DEFAULT_SOURCE

#include <arpa/inet.h>
#include <pcap.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>

#define ETHER_TYPE_IPV4 0x0800
#define ETHERNET_HEADER_LEN 14
#define IP_MIN_HEADER_LEN 20
#define TCP_MIN_HEADER_LEN 20
#define MAX_PAYLOAD_PRINT 1024

struct ethheader {
    u_char ether_dhost[6];
    u_char ether_shost[6];
    u_short ether_type;
};

struct ipheader {
    unsigned char iph_ihl:4;
    unsigned char iph_ver:4;
    unsigned char iph_tos;
    unsigned short int iph_len;
    unsigned short int iph_ident;
    unsigned short int iph_flag:3;
    unsigned short int iph_offset:13;
    unsigned char iph_ttl;
    unsigned char iph_protocol;
    unsigned short int iph_chksum;
    struct in_addr iph_sourceip;
    struct in_addr iph_destip;
};

struct tcpheader {
    u_short tcp_sport;
    u_short tcp_dport;
    u_int tcp_seq;
    u_int tcp_ack;
    u_char tcp_offx2;
#define TH_OFF(th) (((th)->tcp_offx2 & 0xf0) >> 4)
    u_char tcp_flags;
    u_short tcp_win;
    u_short tcp_sum;
    u_short tcp_urp;
};

static void print_mac(const u_char *mac)
{
    printf("%02x:%02x:%02x:%02x:%02x:%02x",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static size_t min_size(size_t a, size_t b)
{
    return a < b ? a : b;
}

static int select_device(int argc, char *argv[], char *dev, size_t dev_size,
                         char *errbuf)
{
    if (argc >= 2) {
        snprintf(dev, dev_size, "%s", argv[1]);
        return 0;
    }

    pcap_if_t *alldevs = NULL;
    if (pcap_findalldevs(&alldevs, errbuf) == -1 || alldevs == NULL) {
        return -1;
    }

    snprintf(dev, dev_size, "%s", alldevs->name);
    pcap_freealldevs(alldevs);
    return 0;
}

static void print_payload(const u_char *payload, size_t payload_len)
{
    size_t print_len = min_size(payload_len, MAX_PAYLOAD_PRINT);

    for (size_t i = 0; i < print_len; i++) {
        unsigned char c = payload[i];

        if (c == '\r') {
            continue;
        }

        if (c == '\n' || (c >= 0x20 && c < 0x7f)) {
            putchar((char)c);
        } else {
            putchar('.');
        }
    }

    putchar('\n');
}

void got_packet(u_char *args, const struct pcap_pkthdr *header,
                const u_char *packet)
{
    (void)args;

    if (header->caplen < ETHERNET_HEADER_LEN) {
        return;
    }

    const struct ethheader *eth = (const struct ethheader *)packet;
    if (ntohs(eth->ether_type) != ETHER_TYPE_IPV4) {
        return;
    }

    if (header->caplen < ETHERNET_HEADER_LEN + IP_MIN_HEADER_LEN) {
        return;
    }

    const struct ipheader *ip =
        (const struct ipheader *)(packet + ETHERNET_HEADER_LEN);

    if (ip->iph_protocol != IPPROTO_TCP) {
        return;
    }

    int ip_header_len = ip->iph_ihl * 4;
    if (ip_header_len < IP_MIN_HEADER_LEN || ip_header_len > 60) {
        return;
    }

    uint16_t total_ip_len = ntohs(ip->iph_len);
    if (total_ip_len < (uint16_t)ip_header_len) {
        return;
    }

    size_t captured_ip_len = header->caplen - ETHERNET_HEADER_LEN;
    if (captured_ip_len < (size_t)ip_header_len + TCP_MIN_HEADER_LEN) {
        return;
    }

    const struct tcpheader *tcp =
        (const struct tcpheader *)(packet + ETHERNET_HEADER_LEN + ip_header_len);

    int tcp_header_len = TH_OFF(tcp) * 4;
    if (tcp_header_len < TCP_MIN_HEADER_LEN || tcp_header_len > 60) {
        return;
    }

    if (total_ip_len < (uint16_t)(ip_header_len + tcp_header_len)) {
        return;
    }

    if (captured_ip_len < (size_t)(ip_header_len + tcp_header_len)) {
        return;
    }

    const u_char *payload =
        packet + ETHERNET_HEADER_LEN + ip_header_len + tcp_header_len;

    size_t payload_len = total_ip_len - ip_header_len - tcp_header_len;
    size_t captured_payload_len =
        captured_ip_len - ip_header_len - tcp_header_len;
    payload_len = min_size(payload_len, captured_payload_len);

    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &ip->iph_sourceip, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &ip->iph_destip, dst_ip, sizeof(dst_ip));

    printf("============================================================\n");

    printf("[Ethernet Header]\n");
    printf("  Src MAC : ");
    print_mac(eth->ether_shost);
    printf("\n");
    printf("  Dst MAC : ");
    print_mac(eth->ether_dhost);
    printf("\n");

    printf("[IP Header]\n");
    printf("  Src IP  : %s\n", src_ip);
    printf("  Dst IP  : %s\n", dst_ip);

    printf("[TCP Header]\n");
    printf("  Src Port: %u\n", ntohs(tcp->tcp_sport));
    printf("  Dst Port: %u\n", ntohs(tcp->tcp_dport));

    if (payload_len > 0) {
        printf("[Message]\n");
        print_payload(payload, payload_len);
    }

    printf("\n");
}

int main(int argc, char *argv[])
{
    char errbuf[PCAP_ERRBUF_SIZE] = {0};
    char dev[PCAP_BUF_SIZE] = {0};
    pcap_t *handle = NULL;
    struct bpf_program fp;
    int filter_compiled = 0;
    bpf_u_int32 net = PCAP_NETMASK_UNKNOWN;
    bpf_u_int32 mask = PCAP_NETMASK_UNKNOWN;
    const char filter_exp[] = "tcp";
    int exit_code = 1;

    if (select_device(argc, argv, dev, sizeof(dev), errbuf) != 0) {
        fprintf(stderr, "failed to find capture device: %s\n", errbuf);
        return 1;
    }

    printf("[*] capture interface: %s\n", dev);

    if (pcap_lookupnet(dev, &net, &mask, errbuf) == -1) {
        net = PCAP_NETMASK_UNKNOWN;
    }

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        fprintf(stderr, "failed to open device (%s): %s\n", dev, errbuf);
        return 1;
    }

    if (pcap_datalink(handle) != DLT_EN10MB) {
        fprintf(stderr, "unsupported link-layer type: expected Ethernet\n");
        goto cleanup;
    }

    if (pcap_compile(handle, &fp, filter_exp, 1, net) == -1) {
        fprintf(stderr, "failed to compile filter: %s\n", pcap_geterr(handle));
        goto cleanup;
    }
    filter_compiled = 1;

    if (pcap_setfilter(handle, &fp) != 0) {
        fprintf(stderr, "failed to set filter: %s\n", pcap_geterr(handle));
        goto cleanup;
    }

    printf("[*] start capturing TCP packets (Ctrl+C to stop)\n\n");

    if (pcap_loop(handle, -1, got_packet, NULL) == -1) {
        fprintf(stderr, "capture error: %s\n", pcap_geterr(handle));
        goto cleanup;
    }

    exit_code = 0;

cleanup:
    if (filter_compiled) {
        pcap_freecode(&fp);
    }
    if (handle != NULL) {
        pcap_close(handle);
    }

    return exit_code;
}
