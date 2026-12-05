#ifndef SLUICE_AWS_LC_NO_GETENV_H
#define SLUICE_AWS_LC_NO_GETENV_H

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stdlib.h>

static inline char *sluice_aws_lc_disabled_getenv(const char *name) {
    (void)name;
    return (char *)0;
}

#undef getenv
#define getenv(name) sluice_aws_lc_disabled_getenv(name)

#endif
