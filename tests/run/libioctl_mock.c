/* Mocks the ioctl interface of the nbd driver. The connection is lost once, and
 * then the user disconnects the device. Logs to $MOCK_IOCTL_LOG, as the client
 * detaches from the terminal. */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <linux/fs.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include "../../nbd.h"

static void log_line(const char *text)
{
	const char *path = getenv("MOCK_IOCTL_LOG");
	FILE *log = path ? fopen(path, "a") : NULL;

	if (log) {
		fprintf(log, "%s\n", text);
		fclose(log);
	}
}

int ioctl(int fd, unsigned long request, ...)
{
	static int (*real_ioctl)(int, unsigned long, ...) = NULL;
	static int do_it_count = 0;
	va_list ap;
	void *arg;

	va_start(ap, request);
	arg = va_arg(ap, void *);
	va_end(ap);

	switch (request) {
	case NBD_SET_SOCK:
		log_line("connected");
		return 0;
	case NBD_DO_IT:
		/* The kernel returns 0 in both cases */
		switch (++do_it_count) {
		case 1:
			log_line("connection lost");
			return 0;
		case 2:
			/* This is what nbd-client -d sends */
			raise(SIGUSR1);
			log_line("disconnected by user");
			return 0;
		}
		log_line("client did not exit");
		_exit(1);
	case NBD_SET_BLKSIZE:
	case NBD_SET_SIZE_BLOCKS:
	case NBD_CLEAR_SOCK:
	case NBD_SET_FLAGS:
	case NBD_SET_TIMEOUT:
	case BLKROSET:
		return 0;
	}

	if (!real_ioctl)
		real_ioctl = (int (*)(int, unsigned long, ...))dlsym(RTLD_NEXT, "ioctl");
	return real_ioctl(fd, request, arg);
}
