# usage: build.sh [-fsyntax-only], from the lwIP root, harness files in $H
F="-g -DLWIP_TCP_PCB_NUM_EXT_ARGS=1 -DLWIP_INCLUDED_POLARSSL_MD5=1 -Isrc/include -I$H"
SRC="$(for f in init def inet_chksum ip mem memp netif pbuf stats sys tcp tcp_in tcp_out timeouts; do echo src/core/$f.c; done) src/core/ipv4/ip4.c src/core/ipv4/ip4_addr.c src/core/ipv4/icmp.c src/core/ipv4/ip4_frag.c $(ls src/core/ipv6/*.c) src/netif/ppp/polarssl/md5.c $H/test_syncookie.c"
