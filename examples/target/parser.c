#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv) {
    unsigned char data[64];
    if (argc != 2) return 2;
    FILE *file = fopen(argv[1], "rb");
    if (!file) return 2;
    size_t size = fread(data, 1, sizeof(data), file);
    fclose(file);
    if (size < 8 || data[1] != '!') return 0;
    char *buffer = malloc(4);
    if (!buffer) return 2;
    for (int i = 0; i < 8; i++) buffer[i] = (char)data[i];
    printf("%d\n", buffer[0]);
    free(buffer);
    return 0;
}

