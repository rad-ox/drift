module drift_v

import os

#include <windows.h>

@[typedef]
struct C.OVERLAPPED {}

fn C.CreateFileW(&u16, u32, u32, voidptr, u32, u32, voidptr) voidptr
fn C.LockFileEx(voidptr, u32, u32, u32, u32, &C.OVERLAPPED) int
fn C.CloseHandle(voidptr) bool
fn C.MoveFileExW(&u16, &u16, u32) int
fn C.GetLastError() u32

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
