/* Fill the SYN queue of a listener, take a SYN cookie, complete the handshake
   after a number of cookie periods have started. */
#include <stdio.h>
#include <string.h>
#include "lwip/init.h"
#include "lwip/mem.h"
#include "lwip/netif.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/tcp.h"

static struct netif netif;
static ip4_addr_t local, remote, mask;
static struct tcp_hdr sent;         /* last segment sent by the stack */
static int accepted, resets;
static struct tcp_pcb *last;
static int opt_mss;

u32_t sys_now(void) { return 0; }

/* the fork takes these from Nanos */
char *ip4addr_ntoa(const ip4_addr_t *a) { (void)a; return (char *)""; }
char *ip6addr_ntoa(const ip6_addr_t *a) { (void)a; return (char *)""; }

static err_t output(struct netif *n, struct pbuf *p, const ip4_addr_t *dst)
{
  (void)n; (void)dst;
  pbuf_copy_partial(p, &sent, TCP_HLEN, IP_HLEN);
  if (TCPH_FLAGS(&sent) & TCP_RST)
    resets++;
  return ERR_OK;
}

static err_t init_if(struct netif *n) { n->output = output; n->mtu = 1500; return ERR_OK; }

static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
  (void)arg;
  if (err == ERR_OK) {
    accepted++, last = pcb;
    tcp_backlog_accepted(pcb);   /* what an accept() does */
  }
  return ERR_OK;
}

static void segment(u16_t port, u32_t seqno, u32_t ackno, u8_t flags)
{
  struct pbuf *p = pbuf_alloc(PBUF_RAW, IP_HLEN + TCP_HLEN + (opt_mss ? 4 : 0), PBUF_RAM);
  struct ip_hdr *ip = p->payload;
  struct tcp_hdr *tcp = (struct tcp_hdr *)((u8_t *)p->payload + IP_HLEN);
  memset(p->payload, 0, p->len);
  IPH_VHL_SET(ip, 4, IP_HLEN / 4);
  IPH_LEN_SET(ip, lwip_htons(p->len));
  IPH_TTL_SET(ip, 64);
  IPH_PROTO_SET(ip, IP_PROTO_TCP);
  ip4_addr_copy(ip->src, remote);
  ip4_addr_copy(ip->dest, local);
  tcp->src = lwip_htons(port);
  tcp->dest = lwip_htons(80);
  tcp->seqno = lwip_htonl(seqno);
  tcp->ackno = lwip_htonl(ackno);
  TCPH_HDRLEN_FLAGS_SET(tcp, TCP_HLEN / 4 + (opt_mss ? 1 : 0), flags);
  if (opt_mss) {
    u8_t *o = (u8_t *)(tcp + 1);
    o[0] = 2; o[1] = 4; o[2] = opt_mss >> 8; o[3] = opt_mss & 0xff;
  }
  tcp->wnd = lwip_htons(8192);
  ip4_input(p, &netif);
}


static u32_t cookie_at(u32_t ticks);

/* passive_open hook: refuse the PCB, or fill the accept queue after the early check
   (what a connection completing on another CPU does) so that a cookie PCB stays in SYN_RCVD */
static int hook;
static err_t passive_open(u8_t id, struct tcp_pcb_listen *lpcb, struct tcp_pcb *cpcb)
{
  (void)id; (void)cpcb;
  if (hook == 1)
    return ERR_MEM;
  if (hook == 2)
    lpcb->accepts_pending = lpcb->backlog;
  return ERR_OK;
}
static const struct tcp_ext_arg_callbacks cbs = { NULL, passive_open };

static int check(struct tcp_pcb_listen *l, const char *what, int got_acc, int syn, int acc)
{
  int bad = l->syn_pending != syn || accepted != got_acc || l->accepts_pending != acc;
  printf("  %s: accepted %d syn_pending %d accepts_pending %d resets %d, want %d %d %d%s\n", what, accepted,
         l->syn_pending, l->accepts_pending, resets, got_acc, syn, acc, bad ? "  <-- BAD" : "");
  return bad;
}

/* one queued PCB plus a cookie PCB held in SYN_RCVD */
static u32_t held(struct tcp_pcb_listen *l, int *bad)
{
  u32_t c = cookie_at(1280);
  hook = 2;
  segment(2001, 12346, c + 1, TCP_ACK);
  hook = 0;
  *bad |= check(l, "cookie PCB held", 0, 2, 1);
  l->accepts_pending = 0;
  return c;
}

static struct tcp_pcb_listen *start(int backlog)
{
  struct tcp_pcb *pcb = tcp_new(), *l;
  tcp_bind(pcb, IP_ADDR_ANY, 80);
  l = tcp_listen_with_backlog(pcb, backlog);
  tcp_accept(l, on_accept);
  accepted = resets = 0;
  return (struct tcp_pcb_listen *)l;
}

/* fill a queue of one, return the cookie sent to port 2001 */
static u32_t cookie_at(u32_t ticks)
{
  tcp_ticks = ticks;
  segment(2000, 777, 0, TCP_SYN);
  segment(2001, 12345, 0, TCP_SYN);
  return lwip_ntohl(sent.seqno);
}

static int age_case(const char *name, u32_t from, u32_t to, int mss, u32_t flip, int want)
{
  u32_t c;
  start(1);
  opt_mss = mss;
  c = cookie_at(from);
  opt_mss = 0;
  tcp_ticks = to;
  segment(2001, 12346, (c + 1) ^ flip, TCP_ACK);
  printf("%s: accepted %d resets %d mss %d, want accepted %d\n", name, accepted, resets,
         accepted ? last->mss : 0, want);
  return accepted != want || (want && mss && last->mss != mss);
}

int main(int argc, char **argv)
{
  struct tcp_pcb_listen *l;
  u32_t c;
  int i, bad = 0;
  (void)argc;
  lwip_init();
  IP4_ADDR(&local, 10, 0, 0, 1);
  IP4_ADDR(&remote, 10, 0, 0, 2);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  netif_add(&netif, &local, &mask, IP4_ADDR_ANY4, NULL, init_if, ip4_input);
  netif_set_up(&netif);
  netif_set_link_up(&netif);
  netif_set_default(&netif);
  tcp_ext_arg_alloc_id();
  switch (argv[1][0]) {
  case 'k': case 'l': case 'm': case 'n': case 'o': case 'p': case 'q': case 'r':
    l = start(1);
    tcp_ext_arg_set_callbacks((struct tcp_pcb *)l, 0, &cbs);
    break;
  }
  switch (argv[1][0]) {
  case 'k':   /* ext args refuse a cookie PCB, then a SYN PCB */
    c = cookie_at(1280);
    hook = 1;
    segment(2001, 12346, c + 1, TCP_ACK);
    bad |= check(l, "cookie PCB refused", 0, 1, 0);
    for (i = 0; i < 50; i++) tcp_slowtmr();
    segment(2002, 1, 0, TCP_SYN);
    bad |= check(l, "SYN PCB refused", 0, 0, 0);
    break;
  case 'l':   /* no memory for the cookie PCB */
    c = cookie_at(1280);
    while (mem_malloc(sizeof(struct tcp_pcb) - 16) != NULL);
    segment(2001, 12346, c + 1, TCP_ACK);
    bad |= check(l, "cookie PCB not allocated", 0, 1, 0);
    bad |= tcp_active_pcbs == NULL || tcp_active_pcbs->next != NULL;
    break;
  case 'm':   /* RST */
    held(l, &bad);
    segment(2001, 12346, 0, TCP_RST);
    bad |= check(l, "cookie PCB reset", 0, 1, 0);
    segment(2000, 778, 0, TCP_RST);
    bad |= check(l, "queued PCB reset", 0, 0, 0);
    break;
  case 'n':   /* timeout */
    held(l, &bad);
    for (i = 0; i < 50; i++) tcp_slowtmr();
    bad |= check(l, "both expired", 0, 0, 0);
    break;
  case 'o':   /* duplicate cookie ACK completes the held PCB, a third one changes nothing */
    c = held(l, &bad);
    segment(2001, 12346, c + 1, TCP_ACK);
    bad |= check(l, "duplicate ACK", 1, 1, 0);
    segment(2001, 12346, c + 1, TCP_ACK);
    bad |= check(l, "third ACK", 1, 1, 0);
    break;
  case 'p':   /* abort of a held PCB */
    held(l, &bad);
    tcp_abort(tcp_active_pcbs);
    bad |= check(l, "cookie PCB aborted", 0, 1, 0);
    tcp_abort(tcp_active_pcbs);
    bad |= check(l, "queued PCB aborted", 0, 0, 0);
    break;
  case 'q':   /* listener closed under two half-open PCBs; ASan watches */
    c = held(l, &bad);
    tcp_close((struct tcp_pcb *)l);
    segment(2001, 12346, c + 1, TCP_ACK);
    for (i = 0; i < 50; i++) tcp_slowtmr();
    bad |= accepted != 0 || tcp_active_pcbs != NULL;
    printf("  listener closed: accepted %d, PCBs left %d\n", accepted, tcp_active_pcbs != NULL);
    break;
  case 'r':   /* FIN on the ACK that completes a cookie handshake */
    c = cookie_at(1280);
    segment(2001, 12346, c + 1, TCP_ACK | TCP_FIN);
    bad |= check(l, "ACK with FIN", 1, 1, 0);
    break;
  }
  switch (argv[1][0]) {
  case 'a': bad = age_case("last tick of next period, mss 1440", 1280, 1280 + 255, 1440, 0, 1); break;
  case 'b': bad = age_case("two periods later", 1280, 1280 + 256, 1440, 0, 0); break;
  case 'c': bad = age_case("tick counter wraps", 0xffffffffu, 0, 1460, 0, 1); break;
  case 'd': bad = age_case("hash bit flipped", 1407, 1408, 1460, 0x100, 0); break;
  case 'e': bad = age_case("mss index out of table", 1407, 1408, 0, 0x07000000, 0); break;
  case 'i': bad = age_case("first tick of next period", 1407, 1408, 1460, 0, 1); break;
  case 'j': bad = age_case("same period", 1280, 1281, 1460, 0, 1); break;
  case 'f':   /* both the cookie client and the queued client complete */
    l = start(1);
    c = cookie_at(1280);
    segment(2001, 12346, c + 1, TCP_ACK);
    printf("cookie accepted %d: syn_pending %d with one PCB still in SYN_RCVD\n", accepted, l->syn_pending);
    bad = l->syn_pending != 1;
    for (i = 0; i < 50; i++)
      tcp_slowtmr();                              /* the queued client never answers */
    printf("SYN_RCVD expired: syn_pending %d, want 0\n", l->syn_pending);
    bad |= l->syn_pending != 0;
    break;
  case 'g':   /* the queue has emptied when the cookie comes back one period later */
  case 'h':   /* the same within one period */
    l = start(1);
    c = cookie_at(argv[1][0] == 'g' ? 1407 : 1280);
    for (i = 0; i < 50; i++)
      tcp_slowtmr();
    printf("SYN_RCVD expired: syn_pending %d\n", l->syn_pending);
    segment(2001, 12346, c + 1, TCP_ACK);
    printf("late cookie accepted %d: syn_pending %d, want 0\n", accepted, l->syn_pending);
    bad = l->syn_pending != 0;
    break;
  }
  printf("case %s %s\n", argv[1], bad ? "FAIL" : "PASS");
  return bad;
}
