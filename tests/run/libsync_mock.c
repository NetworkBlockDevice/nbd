/* Makes fsync() and fdatasync() fail for the file named by $MOCK_SYNC_FAIL */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

static int mock_sync(int fd, const char *func)
{
	const char *fail = getenv("MOCK_SYNC_FAIL");
	struct stat fd_stat, fail_stat;
	int (*real)(int);

	if (fail && fstat(fd, &fd_stat) == 0 && stat(fail, &fail_stat) == 0 &&
	    fd_stat.st_dev == fail_stat.st_dev &&
	    fd_stat.st_ino == fail_stat.st_ino) {
		errno = EIO;
		return -1;
	}

	real = (int (*)(int))dlsym(RTLD_NEXT, func);
	return real(fd);
}

int fsync(int fd)
{
	return mock_sync(fd, "fsync");
}

int fdatasync(int fd)
{
	return mock_sync(fd, "fdatasync");
}
