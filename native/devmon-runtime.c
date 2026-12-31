#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
    EXIT_USAGE = 64,
    EXIT_UNAVAILABLE = 69,
    EXIT_SOFTWARE = 70,
    EXIT_TIMEOUT = 124,
    POLL_INTERVAL_MS = 10,
    TERM_GRACE_MS = 1000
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
    if (clock_gettime(CLOCK_MONOTONIC, now) != 0) {
        fprintf(stderr, "devmon-runtime: clock_gettime(CLOCK_MONOTONIC): %s\n",
            strerror(errno));
        return -1;
    }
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

static void add_milliseconds(struct timespec *deadline, long milliseconds)
{
    deadline->tv_sec += milliseconds / 1000L;
    deadline->tv_nsec += (milliseconds % 1000L) * 1000000L;
    if (deadline->tv_nsec >= 1000000000L) {
        deadline->tv_sec += 1;
        deadline->tv_nsec -= 1000000000L;
    }
}

static int compare_timespec(const struct timespec *left,
    const struct timespec *right)
{
    if (left->tv_sec < right->tv_sec)
        return -1;
    if (left->tv_sec > right->tv_sec)
        return 1;
    if (left->tv_nsec < right->tv_nsec)
        return -1;
    if (left->tv_nsec > right->tv_nsec)
        return 1;
    return 0;
}

static int sleep_until(const struct timespec *deadline)
{
    int rc;

    do {
        rc = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, deadline, NULL);
    } while (rc == EINTR);
    if (rc != 0) {
        fprintf(stderr, "devmon-runtime: clock_nanosleep(CLOCK_MONOTONIC): %s\n",
            strerror(rc));
        return -1;
    }
    return 0;
}

static int command_sleep_ms(long milliseconds)
{
    struct timespec deadline;

    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        fprintf(stderr, "devmon-runtime: clock_gettime(CLOCK_MONOTONIC): %s\n",
            strerror(errno));
        return EXIT_SOFTWARE;
    }
    add_milliseconds(&deadline, milliseconds);
    if (sleep_until(&deadline) != 0)
        return EXIT_SOFTWARE;
    return 0;
}

static pid_t waitpid_retry(pid_t child, int *status, int options)
{
    pid_t result;

    do {
        result = waitpid(child, status, options);
    } while (result < 0 && errno == EINTR);
    return result;
}

static int child_exit_status(int status)
{
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    if (WIFSIGNALED(status))
        return 128 + WTERMSIG(status);
    return EXIT_SOFTWARE;
}

static int wait_for_child_until(pid_t child, int *status,
    const struct timespec *deadline)
{
    struct timespec now;
    struct timespec next_poll;
    pid_t waited;

    while (1) {
        waited = waitpid_retry(child, status, WNOHANG);
        if (waited == child)
            return 0;
        if (waited < 0) {
            fprintf(stderr, "devmon-runtime: waitpid: %s\n", strerror(errno));
            return -1;
        }
        if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
            fprintf(stderr,
                "devmon-runtime: clock_gettime(CLOCK_MONOTONIC): %s\n",
                strerror(errno));
            return -1;
        }
        if (compare_timespec(&now, deadline) >= 0)
            return 1;

        next_poll = now;
        add_milliseconds(&next_poll, POLL_INTERVAL_MS);
        if (compare_timespec(&next_poll, deadline) > 0)
            next_poll = *deadline;
        if (sleep_until(&next_poll) != 0)
            return -1;
    }
}

static int kill_and_reap_child(pid_t child, int *status)
{
    pid_t waited;

    waited = waitpid_retry(child, status, WNOHANG);
    if (waited == child)
        return 0;
    if (waited < 0) {
        fprintf(stderr, "devmon-runtime: waitpid before SIGKILL: %s\n",
            strerror(errno));
        return -1;
    }

    if (kill(child, SIGKILL) != 0 && errno != ESRCH) {
        fprintf(stderr, "devmon-runtime: kill(SIGKILL): %s\n", strerror(errno));
        return -1;
    }
    waited = waitpid_retry(child, status, 0);
    if (waited != child) {
        fprintf(stderr, "devmon-runtime: waitpid after SIGKILL: %s\n",
            waited < 0 ? strerror(errno) : "unexpected child result");
        return -1;
    }
    return 0;
}

static int command_run_timeout(long milliseconds, char **command_argv)
{
    struct timespec deadline;
    int status;
    int waited;
    pid_t child;

    if (signal(SIGCHLD, SIG_DFL) == SIG_ERR) {
        fprintf(stderr, "devmon-runtime: signal(SIGCHLD): %s\n", strerror(errno));
        return EXIT_SOFTWARE;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        fprintf(stderr, "devmon-runtime: clock_gettime(CLOCK_MONOTONIC): %s\n",
            strerror(errno));
        return EXIT_SOFTWARE;
    }
    add_milliseconds(&deadline, milliseconds);

    child = fork();
    if (child < 0) {
        fprintf(stderr, "devmon-runtime: fork: %s\n", strerror(errno));
        return EXIT_SOFTWARE;
    }
    if (child == 0) {
        execvp(command_argv[0], command_argv);
        _exit(127);
    }

    waited = wait_for_child_until(child, &status, &deadline);
    if (waited == 0)
        return child_exit_status(status);
    if (waited < 0) {
        kill_and_reap_child(child, &status);
        return EXIT_SOFTWARE;
    }

    if (kill(child, SIGTERM) != 0 && errno != ESRCH) {
        fprintf(stderr, "devmon-runtime: kill(SIGTERM): %s\n", strerror(errno));
        kill_and_reap_child(child, &status);
        return EXIT_SOFTWARE;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
        fprintf(stderr, "devmon-runtime: clock_gettime(CLOCK_MONOTONIC): %s\n",
            strerror(errno));
        kill_and_reap_child(child, &status);
        return EXIT_SOFTWARE;
    }
    add_milliseconds(&deadline, TERM_GRACE_MS);

    waited = wait_for_child_until(child, &status, &deadline);
    if (waited < 0) {
        kill_and_reap_child(child, &status);
        return EXIT_SOFTWARE;
    }
    if (waited > 0 && kill_and_reap_child(child, &status) != 0)
        return EXIT_SOFTWARE;
    return EXIT_TIMEOUT;
}

static void usage(FILE *stream)
{
    fprintf(stream,
        "usage: devmon-runtime mono-ms | sleep-ms <1..600000> | "
        "run-timeout <1..600000> <command> [args...]\n");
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
    if (strcmp(argv[1], "run-timeout") == 0 && argc >= 4) {
        if (parse_milliseconds(argv[2], &milliseconds) != 0) {
            usage(stderr);
            return EXIT_USAGE;
        }
        return command_run_timeout(milliseconds, &argv[3]);
    }
    usage(stderr);
    return EXIT_USAGE;
}
