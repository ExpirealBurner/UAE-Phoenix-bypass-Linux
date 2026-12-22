/* Minimal client: connect(2) to TARGET_IP:TARGET_PORT, send a string,
 * print whatever comes back. With LD_PRELOAD=drover.so and a proxy
 * configured, connect() should transparently go through the proxy. */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s <ip> <port>\n", argv[0]);
        return 1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &addr.sin_addr);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("connect");
        return 1;
    }
    const char *msg = "hello-through-proxy";
    write(fd, msg, strlen(msg));
    char buf[256] = {0};
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n < 0) {
        perror("read");
        return 1;
    }
    printf("got: %.*s\n", (int)n, buf);
    close(fd);
    return 0;
}
