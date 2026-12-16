#ifndef DEVMON_UA_REPLAY_STUBS_H
#define DEVMON_UA_REPLAY_STUBS_H

/* Boundary doubles only; handler.c and util.c are supplied unchanged. */
#include <arpa/inet.h>
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

#define MNL_SOCKET_BUFFER_SIZE 8192
#define MAX_ADDR_PORT_LENGTH 64
#define SEND_BUF_LEN 4096
#define IPV4 4
#define IPV6 6
#define ASSERT assert
#define NFQNL_MSG_VERDICT 1
#define NF_ACCEPT 1
#define NFQA_CT 1
#define CTA_MARK 2
#define LOG_INFO 6
#define LOG_ERR 3
#define LOG_WARNING 4

typedef union { struct in_addr in4; struct in6_addr in6; } ip_address_t;
struct nf_packet {
    bool has_conntrack, has_connmark;
    uint32_t conn_mark, packet_id, queue_num;
    struct { ip_address_t dst; uint16_t dst_port; int ip_version; } orig;
    unsigned char *payload;
    unsigned int payload_len;
};
struct nf_queue { void *nl_socket; };
struct pkt_buff { unsigned char *data, *transport; unsigned int len; };
struct nlmsghdr { unsigned int nlmsg_len; };
struct nlattr { int unused; };
struct ua2f_config { bool use_custom_ua; char *custom_ua; };
extern struct ua2f_config config;

void *memncasemem(const void *, size_t, const void *, size_t);
void init_not_http_cache(void);
bool cache_contains(const char *);
void cache_add(const char *);
void count_ipv4_packet(void);
void count_ipv6_packet(void);
void count_tcp_packet(void);
void count_http_packet(void);
void count_user_agent_packet(void);
void try_print_statistics(void);
void replay_syslog(int, const char *, ...);
#define syslog replay_syslog

struct nlmsghdr *nfqueue_put_header(unsigned int, unsigned int);
void nfq_nlmsg_verdict_put(struct nlmsghdr *, unsigned int, unsigned int);
struct nlattr *mnl_attr_nest_start_check(struct nlmsghdr *, size_t, unsigned int);
bool mnl_attr_put_u32_check(struct nlmsghdr *, size_t, unsigned int, uint32_t);
void mnl_attr_nest_end(struct nlmsghdr *, struct nlattr *);
void nfq_nlmsg_verdict_put_pkt(struct nlmsghdr *, const void *, unsigned int);
int mnl_socket_sendto(void *, const void *, size_t);
struct pkt_buff *pktb_alloc(int, const void *, unsigned int, unsigned int);
void pktb_free(struct pkt_buff *);
unsigned char *pktb_data(struct pkt_buff *);
unsigned int pktb_len(struct pkt_buff *);
struct iphdr *nfq_ip_get_hdr(struct pkt_buff *);
int nfq_ip_set_transport_header(struct pkt_buff *, struct iphdr *);
void *nfq_ip6_get_hdr(struct pkt_buff *);
int nfq_ip6_set_transport_header(struct pkt_buff *, void *, int);
struct tcphdr *nfq_tcp_get_hdr(struct pkt_buff *);
void *nfq_tcp_get_payload(struct tcphdr *, struct pkt_buff *);
unsigned int nfq_tcp_get_payload_len(struct tcphdr *, struct pkt_buff *);
int nfq_tcp_mangle_ipv4(struct pkt_buff *, unsigned int, unsigned int, const char *, unsigned int);
int nfq_tcp_mangle_ipv6(struct pkt_buff *, unsigned int, unsigned int, const char *, unsigned int);
#endif
