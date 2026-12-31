/* What this fork of lwIP takes from the Nanos port, stubbed for the unit tests on a host. */
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/time.h>
#define LWIP_RAND() ((u32_t)rand())
typedef _Bool boolean;
typedef struct sstring { unsigned long len; char *ptr; } sstring;
#define ss(x)           ((sstring){ .len = sizeof(x) - 1, .ptr = (char *)(x) })
#define ss_static_init(x) { .len = sizeof(x) - 1, .ptr = (char *)(x) }
static inline sstring isstring(char *ptr, unsigned long len) { return (sstring){ .len = len, .ptr = ptr }; }
static inline sstring sstring_empty(void) { return (sstring){ .len = 0, .ptr = (char *)"" }; }
static inline sstring sstring_null(void) { return (sstring){ .len = 0, .ptr = 0 }; }
static inline int sstring_is_null(sstring s) { return !s.ptr; }
static inline int sstring_is_empty(sstring s) { return !s.len; }
#define file_ss         isstring((char *)__FILE__, sizeof(__FILE__) - 1)
#define func_ss         isstring((char *)__func__, sizeof(__func__) - 1)
static inline int atoi_sstring(sstring s) { return atoi(s.ptr); }
#define atoi(s) atoi_sstring(s)
typedef unsigned long bytes;
typedef int sys_lock_t;
/* real locks that name their holder, for the lock order test */
void lk_init(int *l);
void lk_lock(int *l);
void lk_unlock(int *l);
int lk_trylock(int *l);
#define SYS_PAUSE()
#define SYS_ARCH_INC(var, val)  __sync_fetch_and_add(&(var), val)
#define SYS_ARCH_DEC(var, val)  __sync_fetch_and_add(&(var), -(val))
#define SYS_ARCH_LOCK_INIT(l)   lk_init(l)
#define SYS_ARCH_LOCK(l)   lk_lock(l)
#define SYS_ARCH_UNLOCK(l)   lk_unlock(l)
#define SYS_ARCH_TRYLOCK(l)   lk_trylock(l)
