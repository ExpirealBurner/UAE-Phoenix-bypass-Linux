/* Sends a fake 74-byte Discord IP-discovery packet (header 00 01 00 46)
 * over UDP to TARGET_IP:TARGET_PORT, to exercise the decoy-packet hook. */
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
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)atoi(argv[2]));
    inet_pton(AF_INET, argv[1], &addr.sin_addr);

    unsigned char pkt[74] = {0};
    pkt[0] = 0x00; pkt[1] = 0x01; pkt[2] = 0x00; pkt[3] = 0x46;
    memcpy(pkt + 4, "REALPKT", 7);

    ssize_t n = sendto(fd, pkt, sizeof(pkt), 0, (struct sockaddr *)&addr, sizeof(addr));
    printf("sent real discovery packet, n=%zd\n", n);
    close(fd);
    return 0;
}
