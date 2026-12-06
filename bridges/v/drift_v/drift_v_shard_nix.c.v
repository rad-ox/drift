module drift_v

import os

#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

fn C.open(&char, int, ...int) int
fn C.flock(int, int) int

fn lock_shard(path string) !int {
	fd := C.open(&char(path.str), C.O_RDWR | C.O_CREAT | C.O_CLOEXEC, 0o600)
	if fd < 0 {
		return os.error_posix()
	}
	for C.flock(fd, C.LOCK_EX) != 0 {
		if C.errno != C.EINTR {
			err := os.error_posix()
			C.close(fd)
			return err
		}
	}
	return fd
}

fn unlock_shard(fd int) {
	C.close(fd)
}

fn rename_shard(src string, dst string) ! {
	if C.rename(&char(src.str), &char(dst.str)) != 0 {
		return os.error_posix()
	}
}
