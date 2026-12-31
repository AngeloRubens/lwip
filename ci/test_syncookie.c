/* Fill the SYN queue of a listener, take a SYN cookie, complete the handshake
   after a number of cookie periods have started. */
#include <stdio.h>
#include <string.h>
#include "lwip/init.h"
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
  (void)arg; (void)pcb;
  if (err == ERR_OK)
    accepted++;
  return ERR_OK;
}

static void segment(u16_t port, u32_t seqno, u32_t ackno, u8_t flags)
{
  struct pbuf *p = pbuf_alloc(PBUF_RAW, IP_HLEN + TCP_HLEN, PBUF_RAM);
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
  TCPH_HDRLEN_FLAGS_SET(tcp, TCP_HLEN / 4, flags);
  tcp->wnd = lwip_htons(8192);
  ip4_input(p, &netif);
}

static int run(u32_t periods, int want_accept)
{
  struct tcp_pcb *pcb = tcp_new(), *l;
  const u32_t isn = 12345;
  u32_t cookie;
  int failed;
  u16_t port = 1000 + 10 * periods;

  tcp_bind(pcb, IP_ADDR_ANY, 80);
  l = tcp_listen_with_backlog(pcb, 1);
  tcp_accept(l, on_accept);
  accepted = resets = 0;
  tcp_ticks = (10 << 7) + 127;                    /* last tick of a period */
  segment(port, isn, 0, TCP_SYN);                 /* takes the only place in the SYN queue */
  memset(&sent, 0, sizeof(sent));
  segment(port + 1, isn, 0, TCP_SYN);             /* answered with a cookie */
  if ((TCPH_FLAGS(&sent) & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK)) {
    printf("periods %u: no SYN-ACK\n", (unsigned)periods);
    return 1;
  }
  cookie = lwip_ntohl(sent.seqno);
  if (periods)
    tcp_ticks = (10 + periods) << 7;              /* first tick of a later period */
  segment(port + 1, isn + 1, cookie + 1, TCP_ACK);
  printf("periods %u: accepted %d, resets %d, want accepted %d\n", (unsigned)periods, accepted, resets, want_accept);
  failed = accepted != want_accept || resets != !want_accept;   /* before the aborts below */
  tcp_close(l);
  while (tcp_active_pcbs)
    tcp_abort(tcp_active_pcbs);
  return failed;
}

int main(void)
{
  int failed;
  lwip_init();
  IP4_ADDR(&local, 10, 0, 0, 1);
  IP4_ADDR(&remote, 10, 0, 0, 2);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  netif_add(&netif, &local, &mask, IP4_ADDR_ANY4, NULL, init_if, ip4_input);
  netif_set_up(&netif);
  netif_set_link_up(&netif);
  netif_set_default(&netif);
  failed = run(0, 1);
  failed += run(1, 1);
  failed += run(2, 0);
  printf("%s\n", failed ? "FAIL" : "PASS");
  return failed != 0;
}
