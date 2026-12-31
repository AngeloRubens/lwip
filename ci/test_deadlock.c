/* Two CPUs in tcp_input() at once: a SYN for a listener, and a RST for a connection of the same
   listener that has not been accepted yet. The interleaving is forced; a lock that stays held for
   two seconds is reported as a deadlock. */
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/ip.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/prot/ip4.h"
#include "lwip/prot/tcp.h"

static struct netif netif;
static ip4_addr_t local, remote, mask;
static struct tcp_pcb_listen *listener;
static __thread int me;                       /* 0 setup, 1 the SYN, 2 the RST */
static int armed, a_ready, b_blocked;

u32_t sys_now(void) { return 0; }
char *ip4addr_ntoa(const ip4_addr_t *a) { (void)a; return (char *)""; }
char *ip6addr_ntoa(const ip6_addr_t *a) { (void)a; return (char *)""; }

static const char *name(int *l)
{
  if (l == (int *)&tcp_mutex) return "tcp_mutex";
  if (listener && l == (int *)&listener->lock) return "listener lock";
  return "pcb lock";
}

static double now(void)
{
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec + t.tv_nsec / 1e9;
}

static void wait_for(int *flag)
{
  double end = now() + 1;
  while (!__atomic_load_n(flag, __ATOMIC_SEQ_CST) && now() < end)
    sched_yield();
}

void lk_init(int *l) { __atomic_store_n(l, 0, __ATOMIC_SEQ_CST); }
int lk_trylock(int *l)
{
  int free = 0;
  return __atomic_compare_exchange_n(l, &free, me + 1, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}
void lk_unlock(int *l) { __atomic_store_n(l, 0, __ATOMIC_SEQ_CST); }

void lk_lock(int *l)
{
  double end;
  /* the SYN holds the listener and is about to take tcp_mutex: let the RST get there first */
  if (armed && me == 1 && l == (int *)&tcp_mutex && listener->lock == me + 1) {
    armed = 0;
    __atomic_store_n(&a_ready, 1, __ATOMIC_SEQ_CST);
    wait_for(&b_blocked);
  }
  end = now() + 2;
  while (!lk_trylock(l)) {
    if (me == 2 && listener && l == (int *)&listener->lock)
      __atomic_store_n(&b_blocked, 1, __ATOMIC_SEQ_CST);
    if (now() > end) {
      printf("DEADLOCK: thread %s waits for %s, held by thread %s\n",
             me == 1 ? "SYN" : "RST", name(l), *l == 2 ? "SYN" : "RST");
      fflush(stdout);
      sleep(1);
      _exit(1);
    }
    sched_yield();
  }
}

static err_t output(struct netif *n, struct pbuf *p, const ip4_addr_t *dst)
{
  (void)n; (void)p; (void)dst;
  return ERR_OK;
}
static err_t init_if(struct netif *n) { n->output = output; n->mtu = 1500; return ERR_OK; }
static err_t on_accept(void *arg, struct tcp_pcb *pcb, err_t err)
{
  (void)arg; (void)pcb; (void)err;            /* the application has not called accept() yet */
  return ERR_OK;
}

static struct tcp_hdr last;
static err_t output_keep(struct netif *n, struct pbuf *p, const ip4_addr_t *dst)
{
  (void)n; (void)dst;
  pbuf_copy_partial(p, &last, TCP_HLEN, IP_HLEN);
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

static void *syn(void *a) { (void)a; me = 1; segment(2001, 500, 0, TCP_SYN); return 0; }
static void *rst(void *a) { (void)a; me = 2; wait_for(&a_ready); segment(2000, 101, 0, TCP_RST); return 0; }

int main(int argc, char **argv)
{
  struct tcp_pcb *pcb;
  pthread_t a, b;
  int established = argc > 1 && argv[1][0] == 'e';
  lwip_init();
  IP4_ADDR(&local, 10, 0, 0, 1);
  IP4_ADDR(&remote, 10, 0, 0, 2);
  IP4_ADDR(&mask, 255, 255, 255, 0);
  netif_add(&netif, &local, &mask, IP4_ADDR_ANY4, NULL, init_if, ip4_input);
  netif_set_up(&netif);
  netif_set_link_up(&netif);
  netif_set_default(&netif);
  pcb = tcp_new();
  tcp_bind(pcb, IP_ADDR_ANY, 80);
  listener = (struct tcp_pcb_listen *)tcp_listen_with_backlog(pcb, 16);
  tcp_accept((struct tcp_pcb *)listener, on_accept);
  netif.output = output_keep;
  segment(2000, 100, 0, TCP_SYN);
  if (established)
    segment(2000, 101, lwip_ntohl(last.seqno) + 1, TCP_ACK);
  netif.output = output;
  printf("%s connection, syn_pending %d accepts_pending %d\n",
         established ? "established, not accepted" : "half open", listener->syn_pending, listener->accepts_pending);
  armed = 1;
  pthread_create(&a, 0, syn, 0);
  pthread_create(&b, 0, rst, 0);
  pthread_join(a, 0);
  pthread_join(b, 0);
  printf("interleaved: %s; no deadlock, syn_pending %d accepts_pending %d\n",
         b_blocked ? "the RST waited for the listener" : "no lock contention",
         listener->syn_pending, listener->accepts_pending);
  return 0;
}
