module drift_v

import os

#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

fn C.open(&char, int, ...int) int
fn C.flock(int, int) int
fn C.unlink(&char) int
fn C.mkdir(&char, u32) int

fn stat_mode(path string) ?u32 {
	if path == '' {
		return none
	}
	st := unsafe { &C.stat(vcalloc(int(sizeof(C.stat)))) }
	ok := unsafe { C.stat(&char(path.str), st) } == 0
	m := st.st_mode & u32(C.S_IFMT)
	unsafe { free(st) }
	return if ok { m } else { none }
}

fn path_is_dir(p string) bool {
	return (stat_mode(p) or { return false }) == u32(C.S_IFDIR)
}

fn path_is_file(p string) bool {
	return (stat_mode(p) or { return false }) != u32(C.S_IFDIR)
}

fn ensure_dir(p string) ! {
	if p == '' || path_is_dir(p) {
		return
	}
	for i := 1; i <= p.len; i++ {
		if i == p.len || p[i] == `/` {
			sub := p[..i]
			ok := path_is_dir(sub) || C.mkdir(&char(sub.str), 0o755) == 0 || C.errno == C.EEXIST
			fs(sub)
			if !ok {
				return os.error_posix()
			}
		}
	}
}

fn rm_if_exists(p string) ! {
	if C.unlink(&char(p.str)) != 0 && C.errno != C.ENOENT {
		return os.error_posix()
	}
}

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
