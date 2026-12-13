#include "detector.h"
#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_READ (1024 * 1024)   /* 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL  len == 0)
        return 0.0;

    size_t count[256] = {0};
    for (size_t i = 0; i < len; i++)
        count[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (count[i] == 0)
            continue;
        double p = (double)count[i] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: fail on symlinks. O_NONBLOCK: don't hang on FIFOs. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0  !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(MAX_READ);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < MAX_READ) {
        ssize_t n = read(fd, buf + total, MAX_READ - total);
        if (n < 0) {
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);

    int result = 0;
    if (total > 0)
        result = shannon_entropy(buf, total) >= threshold;

    free(buf);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    struct dirent *e;
    while (count < max && (e = readdir(d)) != NULL) {
        size_t size = strlen(dir) + strlen(e->d_name) + 2;
        char *path = malloc(size);
        if (path == NULL)
            break;
        snprintf(path, size, "%s/%s", dir, e->d_name);

        /* directories and symlinks return -1, so they are skipped */
        if (looks_encrypted(path, threshold) == 1)
            flagged[count++] = path;
        else
            free(path);
    }
    closedir(d);
    return count;
}
