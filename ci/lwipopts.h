/* TCP over IPv4 only: what the SYN cookie test needs. */
#define NO_SYS                  1
#define SYS_LIGHTWEIGHT_PROT    0
#define LWIP_NETCONN            0
#define LWIP_SOCKET             0
#define LWIP_IPV4               1
#define LWIP_IPV6               1
#define LWIP_ARP                0
#define LWIP_ETHERNET           0
#define LWIP_UDP                0
#define LWIP_RAW                0
#define LWIP_DNS                0
#define LWIP_TCP                1
#define TCP_LISTEN_BACKLOG      1
#define MEM_SIZE                64000
#define PBUF_POOL_SIZE          64
#define CHECKSUM_CHECK_IP       0
#define CHECKSUM_CHECK_TCP      0
/* the fork builds only with the options of the Nanos port */
#define TCP_MSS                 1460
#define LWIP_WND_SCALE          1
#define TCP_RCV_SCALE           2
#define TCP_WND                 0x34000
#define TCP_SND_BUF             0x34000
#define TCP_SND_QUEUELEN        TCP_SNDQUEUELEN_OVERFLOW
#define TCP_SNDLOWAT            (0xFFFE - (4 * TCP_MSS))
#define TCP_QUEUE_OOSEQ         1
#define MEMP_MEM_MALLOC         1
#define MEM_ALIGNMENT           8
