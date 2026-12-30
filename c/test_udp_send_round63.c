/* Test-only linker wrapper. Exercise both short success and a subsequent
 * send failure using real loopback datagrams and the unchanged lab client. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>

int __real_sendmmsg(int, struct mmsghdr *, unsigned, int);

int __wrap_sendmmsg(int fd, struct mmsghdr *msg, unsigned count, int flags) {
    static unsigned calls;
    if (++calls == 2 && getenv("DP_TEST_SEND_ERROR")) {
        errno = EAGAIN;
        return -1;
    }
    return __real_sendmmsg(fd, msg, count > 5 ? 5 : count, flags);
}
