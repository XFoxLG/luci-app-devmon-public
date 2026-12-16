#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum {
    EXIT_USAGE = 64,
    EXIT_UNAVAILABLE = 69,
    EXIT_SOFTWARE = 70
};

static int parse_milliseconds(const char *text, long *value)
{
    char *end = NULL;
    unsigned long parsed;

    if (!text || !*text || text[0] == '-')
        return -1;
    errno = 0;
    parsed = strtoul(text, &end, 10);
    if (errno || !end || *end || parsed == 0 || parsed > 600000UL)
        return -1;
    *value = (long)parsed;
    return 0;
}

static int read_monotonic(struct timespec *now, long long *milliseconds)
{
    if (clock_gettime(CLOCK_MONOTONIC, now) != 0)
        return -1;
    *milliseconds = (long long)now->tv_sec * 1000LL
        + (long long)now->tv_nsec / 1000000LL;
    return 0;
}

static int command_mono_ms(void)
{
    struct timespec now;
    long long milliseconds;

    if (read_monotonic(&now, &milliseconds) != 0)
        return EXIT_SOFTWARE;
    printf("%lld\n", milliseconds);
    return 0;
}

static int command_sleep_ms(long milliseconds)
{
    struct timespec deadline;
    int rc;

    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0)
        return EXIT_SOFTWARE;
    deadline.tv_sec += milliseconds / 1000L;
    deadline.tv_nsec += (milliseconds % 1000L) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    while ((rc = clock_nanosleep(
        CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL)) == EINTR)
        ;
    return rc == 0 ? 0 : EXIT_SOFTWARE;
}

static void usage(FILE *stream)
{
    fprintf(stream, "usage: devmon-runtime mono-ms | sleep-ms <1..600000>\n");
}

int main(int argc, char **argv)
{
    long milliseconds;

    if (argc < 2) {
        usage(stderr);
        return EXIT_USAGE;
    }
    if (strcmp(argv[1], "mono-ms") == 0 && argc == 2)
        return command_mono_ms();
    if (strcmp(argv[1], "sleep-ms") == 0 && argc == 3) {
        if (parse_milliseconds(argv[2], &milliseconds) != 0) {
            usage(stderr);
            return EXIT_USAGE;
        }
        return command_sleep_ms(milliseconds);
    }
    usage(stderr);
    return EXIT_USAGE;
}
