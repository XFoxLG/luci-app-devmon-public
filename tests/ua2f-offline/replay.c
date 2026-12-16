/* Compile the complete, unchanged upstream handler, not a mirror parser. */
#include "replay_stubs.h"
#include "handler.c"

struct ua2f_config config;
static unsigned char observed[8192];
static unsigned int observed_len, mangle_calls, verdict_calls;
static bool mark_written;
static uint32_t written_mark;
static char cache_key[64];
static unsigned int cache_initializations;

void replay_syslog(int priority, const char *format, ...) {
    /* Deliberately do not dereference variadic UA data. This excludes the
       original unterminated custom-UA syslog buffer from memory-safety proof. */
    (void)priority; (void)format;
}
void init_not_http_cache(void) { cache_initializations++; }
bool cache_contains(const char *s) { return cache_key[0] && !strcmp(s, cache_key); }
void cache_add(const char *s) { snprintf(cache_key, sizeof(cache_key), "%s", s); }
void count_ipv4_packet(void) {}
void count_ipv6_packet(void) {}
void count_tcp_packet(void) {}
void count_http_packet(void) {}
void count_user_agent_packet(void) {}
void try_print_statistics(void) {}

struct nlmsghdr *nfqueue_put_header(unsigned int q, unsigned int t) {
    (void)q; (void)t;
    struct nlmsghdr *h = calloc(1, sizeof(*h));
    h->nlmsg_len = sizeof(*h); return h;
}
void nfq_nlmsg_verdict_put(struct nlmsghdr *h, unsigned int id, unsigned int verdict) {
    (void)h; (void)id; assert(verdict == NF_ACCEPT);
}
struct nlattr *mnl_attr_nest_start_check(struct nlmsghdr *h, size_t n, unsigned int t) {
    static struct nlattr a; (void)h; (void)n; (void)t; return &a;
}
bool mnl_attr_put_u32_check(struct nlmsghdr *h, size_t n, unsigned int t, uint32_t v) {
    (void)h; (void)n; (void)t; mark_written = true; written_mark = ntohl(v); return true;
}
void mnl_attr_nest_end(struct nlmsghdr *h, struct nlattr *a) { (void)h; (void)a; }
void nfq_nlmsg_verdict_put_pkt(struct nlmsghdr *h, const void *p, unsigned int n) {
    (void)h; assert(n <= sizeof(observed)); memcpy(observed, p, n); observed_len = n;
}
int mnl_socket_sendto(void *s, const void *p, size_t n) {
    (void)s; (void)p; verdict_calls++; return (int)n;
}
struct pkt_buff *pktb_alloc(int af, const void *p, unsigned int n, unsigned int extra) {
    (void)af; (void)extra;
    struct pkt_buff *b = calloc(1, sizeof(*b));
    b->data = malloc(n); memcpy(b->data, p, n); b->len = n; return b;
}
void pktb_free(struct pkt_buff *b) { free(b->data); free(b); }
unsigned char *pktb_data(struct pkt_buff *b) { return b->data; }
unsigned int pktb_len(struct pkt_buff *b) { return b->len; }
struct iphdr *nfq_ip_get_hdr(struct pkt_buff *b) {
    return b->len >= 20 && (b->data[0] >> 4) == 4 ? (struct iphdr *)b->data : NULL;
}
int nfq_ip_set_transport_header(struct pkt_buff *b, struct iphdr *h) {
    if (!h || h->ihl < 5 || h->ihl * 4u > b->len) return -1;
    b->transport = b->data + h->ihl * 4u; return 0;
}
void *nfq_ip6_get_hdr(struct pkt_buff *b) { (void)b; return NULL; }
int nfq_ip6_set_transport_header(struct pkt_buff *b, void *h, int p) {
    (void)b; (void)h; (void)p; assert(!"IPv6 is outside this replay"); return -1;
}
struct tcphdr *nfq_tcp_get_hdr(struct pkt_buff *b) {
    return b->transport && b->len >= 40 ? (struct tcphdr *)b->transport : NULL;
}
void *nfq_tcp_get_payload(struct tcphdr *h, struct pkt_buff *b) { (void)b; return (char *)h + h->doff * 4u; }
unsigned int nfq_tcp_get_payload_len(struct tcphdr *h, struct pkt_buff *b) {
    return b->len - ((unsigned char *)nfq_tcp_get_payload(h, b) - b->data);
}
int nfq_tcp_mangle_ipv4(struct pkt_buff *b, unsigned int off, unsigned int old_n,
                         const char *replacement, unsigned int new_n) {
    assert(old_n == new_n); assert(40u + off + new_n <= b->len);
    memcpy(b->data + 40 + off, replacement, new_n); mangle_calls++; return 1;
}
int nfq_tcp_mangle_ipv6(struct pkt_buff *b, unsigned int off, unsigned int old_n,
                         const char *replacement, unsigned int new_n) {
    (void)b; (void)off; (void)old_n; (void)replacement; (void)new_n;
    assert(!"IPv6 is outside this replay"); return 0;
}

static void reset(const char *custom) {
    free(replacement_user_agent_string); replacement_user_agent_string = NULL;
    conntrack_info_available = true; cache_initialized = false;
    cache_key[0] = 0; cache_initializations = 0;
    config.use_custom_ua = custom != NULL; config.custom_ua = (char *)custom;
    init_handler();
}
static void packet(const char *p, size_t n, bool ct, uint32_t mark, const char *dst) {
    assert(40 + n <= sizeof(observed));
    struct nf_packet pkt = {.has_conntrack = ct, .has_connmark = mark != 0,
                            .conn_mark = mark, .payload_len = (unsigned int)(40 + n)};
    pkt.orig.ip_version = IPV4; pkt.orig.dst_port = 80;
    assert(inet_pton(AF_INET, dst, &pkt.orig.dst.in4) == 1);
    pkt.payload = calloc(1, pkt.payload_len);
    struct iphdr *ip = (struct iphdr *)pkt.payload;
    ip->version = 4; ip->ihl = 5; ip->protocol = IPPROTO_TCP;
    ip->tot_len = htons(pkt.payload_len); ip->daddr = pkt.orig.dst.in4.s_addr;
    ((struct tcphdr *)(pkt.payload + 20))->doff = 5;
    memcpy(pkt.payload + 40, p, n);
    memcpy(observed, pkt.payload, pkt.payload_len); observed_len = pkt.payload_len;
    mangle_calls = verdict_calls = 0; mark_written = false; written_mark = 0;
    const struct nf_queue q = {0}; handle_packet(&q, &pkt);
    assert(verdict_calls == 1); assert(observed_len == 40 + n);
}
static void result(const char *name) { printf("{\"case\":\"%s\",\"passed\":true}\n", name); }
static void exact(const char *name, const char *input, const char *output, const char *custom, unsigned int calls) {
    reset(custom); packet(input, strlen(input), true, 0, "198.51.100.7");
    assert(strlen(input) == strlen(output));
    assert(!memcmp(observed + 40, output, strlen(output))); assert(mangle_calls == calls);
    result(name);
}

int main(void) {
    const char *request = "GET / HTTP/1.1\r\nHost: offline.test\r\nUser-Agent: abcdefgh\r\n\r\n";
    const char *rewritten = "GET / HTTP/1.1\r\nHost: offline.test\r\nUser-Agent: FFFFFFFF\r\n\r\n";
    exact("default-f-preserves-length", request, rewritten, NULL, 1);
    exact("custom-long-truncates", "GET / HTTP/1.1\r\nUser-Agent: app\r\n\r\n",
          "GET / HTTP/1.1\r\nUser-Agent: Moz\r\n\r\n", "Mozilla/5.0", 1);
    exact("custom-short-space-pads", request,
          "GET / HTTP/1.1\r\nHost: offline.test\r\nUser-Agent: Test    \r\n\r\n", "Test", 1);
    exact("custom-equal-length", request,
          "GET / HTTP/1.1\r\nHost: offline.test\r\nUser-Agent: Custom/1\r\n\r\n", "Custom/1", 1);
    exact("case-insensitive-no-space", "GET / HTTP/1.1\r\nuSeR-aGeNt:app\r\n\r\n",
          "GET / HTTP/1.1\r\nuSeR-aGeNt:FFF\r\n\r\n", NULL, 1);
    exact("duplicate-headers", "GET / HTTP/1.1\r\nUser-Agent: app\r\nUser-Agent: tool\r\n\r\n",
          "GET / HTTP/1.1\r\nUser-Agent: FFF\r\nUser-Agent: FFFF\r\n\r\n", NULL, 2);

    reset(NULL);
    for (unsigned int i = 0; i < 3; i++) {
        packet(request, strlen(request), true, i ? 44 : 0, "198.51.100.7");
        assert(!memcmp(observed + 40, rewritten, strlen(rewritten))); assert(mangle_calls == 1);
    }
    result("three-complete-requests-http-mark44");

    size_t cuts[] = {(size_t)(strstr(request, "User-Agent") - request + 5),
                     (size_t)(strstr(request, "abcdefgh") - request + 4),
                     (size_t)(strstr(request, "abcdefgh") - request + 8)};
    const char *names[] = {"split-header-name-leaks", "split-header-value-leaks", "split-before-cr-leaks"};
    for (unsigned int i = 0; i < 3; i++) {
        reset(NULL); packet(request, cuts[i], true, 0, "198.51.100.7");
        assert(!memcmp(observed + 40, request, cuts[i])); assert(mangle_calls == 0);
        uint32_t first_mark = written_mark;
        packet(request + cuts[i], strlen(request) - cuts[i], true, first_mark, "198.51.100.7");
        assert(!memcmp(observed + 40, request + cuts[i], strlen(request) - cuts[i])); assert(mangle_calls == 0);
        result(names[i]);
    }

    reset(NULL);
    for (unsigned int i = 0; i < 2; i++) {
        packet(request, strlen(request), i != 0, 0, "198.51.100.7");
        assert(!memcmp(observed + 40, rewritten, strlen(rewritten))); assert(mangle_calls == 1);
        assert(!mark_written); assert(!conntrack_info_available);
    }
    assert(cache_initializations == 0); result("missing-conntrack-still-rewrites");

    reset(NULL);
    const char *non_http = "not-an-http-payload-with-enough-bytes";
    packet(non_http, strlen(non_http), true, 33, "198.51.100.7");
    assert(mark_written && written_mark == 43 && cache_key[0]);
    packet(request, strlen(request), true, 0, "198.51.100.7");
    assert(!memcmp(observed + 40, request, strlen(request))); assert(mangle_calls == 0);
    assert(mark_written && written_mark == 43);
    packet(request, strlen(request), true, 0, "198.51.100.8");
    assert(!memcmp(observed + 40, rewritten, strlen(rewritten))); assert(mangle_calls == 1);
    result("mark33-target-cache-skips-next-connection");
    free(replacement_user_agent_string); replacement_user_agent_string = NULL;
    return 0;
}
