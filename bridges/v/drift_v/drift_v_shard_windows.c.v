module drift_v

import os

#include <windows.h>

@[typedef]
struct C.OVERLAPPED {}

fn C.CreateFileW(&u16, u32, u32, voidptr, u32, u32, voidptr) voidptr
fn C.LockFileEx(voidptr, u32, u32, u32, u32, &C.OVERLAPPED) int
fn C.CloseHandle(voidptr) bool
fn C.MoveFileExW(&u16, &u16, u32) int
fn C.DeleteFileW(&u16) int
fn C.GetFileAttributesW(&u16) u32
fn C.GetLastError() u32

fn win_attr(p string) u32 {
	if p == '' {
		return u32(0xffffffff)
	}
	w := p.to_wide()
	a := C.GetFileAttributesW(w)
	unsafe { free(w) }
	return a
}

fn path_is_dir(p string) bool {
	a := win_attr(p)
	return a != u32(0xffffffff) && (a & u32(C.FILE_ATTRIBUTE_DIRECTORY)) != 0
}

fn path_is_file(p string) bool {
	a := win_attr(p)
	return a != u32(0xffffffff) && (a & u32(C.FILE_ATTRIBUTE_DIRECTORY)) == 0
}

fn ensure_dir(p string) ! {
	if p != '' && !path_is_dir(p) {
		os.mkdir_all(p)!
	}
}

fn rm_if_exists(p string) ! {
	w := p.to_wide()
	ok := C.DeleteFileW(w) != 0
	unsafe { free(w) }
	if !ok {
		c := C.GetLastError()
		if c != u32(C.ERROR_FILE_NOT_FOUND) && c != u32(C.ERROR_PATH_NOT_FOUND) {
			return os.error_win32(code: int(c))
		}
	}
}

fn shard_win_error() IError {
	return os.error_win32(code: int(C.GetLastError()))
}

fn lock_shard(path string) !voidptr {
	wide := path.to_wide()
	handle := C.CreateFileW(wide, C.GENERIC_READ | C.GENERIC_WRITE, C.FILE_SHARE_READ | C.FILE_SHARE_WRITE,
		unsafe { nil }, C.OPEN_ALWAYS, C.FILE_ATTRIBUTE_NORMAL, unsafe { nil })
	defer {
		unsafe { free(wide) }
	}
	if handle == voidptr(-1) {
		return shard_win_error()
	}
	mut offset := C.OVERLAPPED{}
	if C.LockFileEx(handle, C.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &offset) == 0 {
		err := shard_win_error()
		C.CloseHandle(handle)
		return err
	}
	return handle
}

fn unlock_shard(handle voidptr) {
	C.CloseHandle(handle)
}

fn rename_shard(src string, dst string) ! {
	source, dest := src.to_wide(), dst.to_wide()
	defer {
		unsafe {
			free(source)
			free(dest)
		}
	}
	if C.MoveFileExW(source, dest, C.MOVEFILE_REPLACE_EXISTING) == 0 {
		return shard_win_error()
	}
}
