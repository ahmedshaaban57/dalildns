/* Resolve one name with glibc getaddrinfo (AF_INET) and print the result.
 * Used in an isolated mount namespace whose /etc/resolv.conf points at one
 * lab resolver. Exit 0 with addresses, 2 when getaddrinfo fails. */
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2) { fprintf(stderr, "usage: gai NAME\n"); return 64; }
    struct addrinfo hints, *res, *p;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    int rc = getaddrinfo(argv[1], NULL, &hints, &res);
    if (rc != 0) { printf("getaddrinfo %s: error %d (%s)\n", argv[1], rc, gai_strerror(rc)); return 2; }
    int n = 0;
    for (p = res; p; p = p->ai_next, n++) {
        char buf[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &((struct sockaddr_in *)p->ai_addr)->sin_addr, buf, sizeof buf);
        printf("getaddrinfo %s: %s\n", argv[1], buf);
    }
    printf("getaddrinfo %s: %d address(es)\n", argv[1], n);
    return 0;
}
