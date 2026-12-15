#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>

int main(void) {
    printf("[*] Running Credential Stealer Simulation...\n");

    /* Attempt 1: Sensitive credential database /etc/shadow */
    printf("[*] Accessing /etc/shadow...\n");
    int fd1 = open("/etc/shadow", O_RDONLY);
    if (fd1 >= 0) {
        printf("[*] Opened /etc/shadow successfully\n");
        close(fd1);
    } else {
        printf("[*] /etc/shadow access denied (expected for non-root)\n");
    }

    /* Attempt 2: SSH private key */
    printf("[*] Accessing SSH private key...\n");
    int fd2 = open("/tmp/id_rsa", O_RDONLY);
    if (fd2 >= 0) close(fd2);

    /* Attempt 3: User registry /etc/passwd */
    printf("[*] Accessing /etc/passwd...\n");
    int fd3 = open("/etc/passwd", O_RDONLY);
    if (fd3 >= 0) close(fd3);

    printf("[+] SUCCESS: Credential access reconnaissance completed.\n");
    return 0;
}
