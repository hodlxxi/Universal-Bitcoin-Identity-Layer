/* Test the real bind syscalls in the TURN process before executing coturn. */
#include <errno.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static void require(bool ok, const char *reason, int port)
{
    if (!ok) {
        fprintf(stderr, "IAC TURN probe: %s (%d)\n", reason, port);
        exit(EXIT_FAILURE);
    }
}

static void check_port(unsigned short port, bool allowed)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    require(fd >= 0, "could not create an IPv4 UDP socket", port);
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    int result = bind(fd, (const struct sockaddr *)&address, sizeof(address));
    require(allowed ? result == 0 : result == -1 && errno == EPERM,
            allowed ? "approved UDP bind failed" : "out-of-range UDP bind was not rejected with EPERM", port);
    close(fd);
}

int main(int argc, char **argv)
{
    require(argc >= 2 && geteuid() != 0, "probe must run as the unprivileged fixture service", 0);
    check_port(13478, true);
    for (unsigned short port = 20000; port <= 20015; port++)
        check_port(port, true);
    const unsigned short rejected[] = {0, 443, 3478, 13477, 13479, 19999, 20016, 65535};
    for (size_t i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++)
        check_port(rejected[i], false);

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, IPPROTO_TCP);
    require(fd == -1 && errno == EPERM, "IPv4 TCP socket escaped the INET create hook", 13478);
    fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    require(fd == -1 && (errno == EPERM || errno == EAFNOSUPPORT), "IPv6 UDP socket was available", 13478);
    puts("TURN probe: 17 UDP ports allowed, 8 forbidden UDP bind calls returned EPERM, TCP and IPv6 denied.");
    fflush(stdout);
    execv(argv[1], &argv[1]);
    perror("execute isolated coturn");
    return EXIT_FAILURE;
}
