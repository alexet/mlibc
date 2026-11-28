#include "mlibc/tcb.hpp"
#include <abi-bits/errno.h>
#include <abi-bits/fcntl.h>
#include <abi-bits/seek-whence.h>
#include <abi-bits/signal.h>
#include <abi-bits/vm-flags.h>
#include <bits/ensure.h>
#include <dirent.h>
#include <etos-idl/fs.hpp>
#include <etos-idl/pipes.hpp>
#include <etos-idl/proc.hpp>
#include <etos/syscall.hpp>
#include <mlibc/all-sysdeps.hpp>
#include <mlibc/fsfd_target.hpp>
#include <stdint.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/utsname.h>

#define STUB()                                                                                     \
	({                                                                                             \
		__ensure(!"STUB function was called");                                                     \
		__builtin_unreachable();                                                                   \
	})

namespace mlibc {

// ── filesystem: fd table + path resolution ──────────────────────────────────────
//
// An etos object-descriptor slot is already fd-shaped (a small per-process
// integer naming a kernel-tracked resource, closed by a dedicated syscall —
// see `kernel/src/process.rs`'s slot-reusing `Vec<Slot>`), so `Open` hands the
// freshly-opened `File`'s object slot back directly as the POSIX fd; no
// separate fd-allocation layer. The only extra state needed is the read/write
// offset, since etos's `File` RPCs are offset-explicit (`read_at`/`write_at`),
// not stream-positioned like POSIX `read`/`write`. fd 0/1/2 are never real
// files (they're the stdin/stdout pipes and the self-Proc capability) so they
// never appear in this table.
namespace {

struct SpinLock {
	void lock() {
		while (__atomic_test_and_set(&flag, __ATOMIC_ACQUIRE)) {
		}
	}
	void unlock() { __atomic_clear(&flag, __ATOMIC_RELEASE); }
	char flag = 0;
};

constexpr size_t MAX_OPEN_FILES = 128;

struct OffsetEntry {
	bool used = false;
	uint32_t fd = 0;
	uint64_t offset = 0;
	bool append = false; // O_APPEND: every write goes to the current end of file
};

SpinLock fsLock;
uint32_t rootFolderSlot = etos::NO_SLOT; // lazily opened, guarded by fsLock
OffsetEntry offsetTable[MAX_OPEN_FILES];

// ── directories: OpenDir/ReadEntries (opendir/readdir) ─────────────────────
//
// Separate from `offsetTable` above: a directory has no byte offset to
// track (idl/fs.idl's `DirStream.Next()` is itself the whole iteration
// cursor, server-side), so the only per-open state is which `DirStream`
// object slot backs a given fd. Kept in its own small table, guarded by the
// same `fsLock`, rather than reusing `OffsetEntry` for a field it'd never
// use.
constexpr size_t MAX_OPEN_DIRS = 16;

struct DirEntryHandle {
	bool used = false;
	uint32_t fd = 0;
	uint32_t dirStreamSlot = etos::NO_SLOT;
};

DirEntryHandle dirTable[MAX_OPEN_DIRS];

// A directory "fd" here is never a real object-table slot (unlike a file
// fd, which *is* the File object's slot directly — see this section's own
// header comment) — it's a synthetic index into `dirTable`. Offsetting by
// a large constant keeps it from ever colliding with a real slot number
// (small positive integers, assigned low-to-high by the kernel) so a
// caller passing a directory fd into a file-fd path (or vice versa) fails
// a lookup instead of aliasing some unrelated open file.
constexpr uint32_t DIR_FD_BASE = 0x40000000;

DirEntryHandle *findDirEntryLocked(int fd) {
	if (static_cast<uint32_t>(fd) < DIR_FD_BASE)
		return nullptr;
	uint32_t idx = static_cast<uint32_t>(fd) - DIR_FD_BASE;
	if (idx >= MAX_OPEN_DIRS || !dirTable[idx].used)
		return nullptr;
	return &dirTable[idx];
}

// Close an object slot, via the generated client's shared runtime (the same
// global RPC-close call thread.cpp's own closeSlot-equivalent uses).
void closeSlot(uint32_t slot) {
	etos_idl::rpc_close(slot);
}

OffsetEntry *findEntryLocked(int fd) {
	for (auto &e : offsetTable) {
		if (e.used && e.fd == static_cast<uint32_t>(fd))
			return &e;
	}
	return nullptr;
}

// Any declared `App` error from a Folder.OpenFile/OpenFolder call maps to
// ENOENT: real servers almost always produce `NOT_FOUND` here (see
// idl/fs.idl's header comment). The one exception is rootfsd answering
// `OpenFile` on a mountpoint with `NOT_A_FILE` — a directory, so the open
// fails either way and ENOENT is not a misreport, just less specific than
// EISDIR would be. The remaining declared variants (NOT_A_FOLDER/
// PERMISSION_DENIED/INVALID_NAME) aren't produced by any real server today,
// so there's nothing finer to distinguish yet. A transport-level failure maps
// to EIO, matching this function's previous raw-syscall behavior.
template <typename E>
int mapOpenErrno(const etos_idl::CallError<E> &err) {
	return err.kind == etos_idl::ErrKind::App ? ENOENT : EIO;
}

// Open the process's FS-slot FileSystem's root Folder once and cache its
// slot. Fails if the process wasn't `run`-spawned with a FileSystem
// capability at the well-known `etos::FS` slot.
bool ensureRootLocked() {
	if (rootFolderSlot != etos::NO_SLOT)
		return true;
	// A zero-length `permissions` buffer still needs a non-null, aligned
	// pointer: the kernel's generated dispatch builds a slice via
	// `core::slice::from_raw_parts(ptr, len)`, which is UB (and trips a debug
	// assertion) for a null `ptr` even when `len == 0`.
	static const uint8_t kNoPermissions = 0;
	// `etos::FS` is a borrowed, persistent per-process capability slot, not
	// something this call owns — release the temporary wrapper immediately
	// after the call so its destructor doesn't close it (see the matching
	// comment on `dirBorrow` in resolvePathLocked for why this matters).
	Folder root(etos::NO_SLOT);
	FileSystem fs(etos::FS);
	auto err = fs.root(&kNoPermissions, 0, &root);
	fs.release();
	if (!err.is_ok())
		return false;
	rootFolderSlot = root.release();
	return true;
}

// Skip leading '/' and any "./" segments, reducing a bare "." (or "./",
// "././", etc.) to the empty string — the same "already at the root" case
// an all-slashes path already reduces to. etos has no per-process cwd/chdir
// concept, so "." always means "the FS root" here; but no `Folder` actually
// has a child literally named ".", so leaving one as an ordinary path
// component would always fail with NOT_FOUND rather than resolving to the
// root. This is what makes `ls` (no args resolves to ".") and `cat ./foo`
// style paths work instead of failing outright — confirmed as a real bug via
// a QEMU boot where `ls` silently failed to open "." and printed nothing
// (compounded by etos having no real stderr, so the failure was invisible).
const char *skipDotSlash(const char *pathname) {
	while (true) {
		while (*pathname == '/')
			pathname++;
		if (pathname[0] == '.' && (pathname[1] == '/' || pathname[1] == '\0')) {
			pathname += 1;
			continue;
		}
		break;
	}
	return pathname;
}

// Resolve `pathname` (relative to the FS root — leading `/` and `./` are
// stripped; etos `Folder` names reject `..` outright, so there is no `..`
// traversal to handle) to a freshly-opened `File` object slot. Intermediate
// directory slots are closed as the walk descends; only the final File slot
// is left open. Returns `UINT32_MAX` and sets `*err` on failure.
uint32_t resolvePathLocked(const char *pathname, int *err) {
	if (!ensureRootLocked()) {
		*err = ENOENT;
		return UINT32_MAX;
	}
	pathname = skipDotSlash(pathname);
	if (*pathname == '\0') {
		*err = ENOENT;
		return UINT32_MAX;
	}

	uint32_t dir = rootFolderSlot;
	bool dirIsRoot = true;

	while (true) {
		// Hand-rolled instead of strchr/strlen: this file is linked into
		// ld.so too (rtld_sources in sysdeps/etos/meson.build), which has no
		// libc string implementation available to it.
		const char *slash = pathname;
		while (*slash != '\0' && *slash != '/')
			slash++;
		size_t len = static_cast<size_t>(slash - pathname);
		slash = (*slash == '/') ? slash : nullptr;
		bool last = (slash == nullptr) || slash[1] == '\0';

		uint32_t nextSlot = etos::NO_SLOT;
		bool ok;
		// `dir` is a *borrowed* slot (the persistent root folder, or an
		// intermediate directory this loop still owns via `dirIsRoot`/manual
		// `closeSlot` below) — never construct a bare `Folder(dir)` temporary
		// to call a method on it, since its destructor would close `dir` at
		// the end of the full expression regardless of ownership. `.release()`
		// it back immediately after the call instead (confirmed as a real
		// bug: the very first `Folder(dir).open_file(...)` call closed the
		// root folder slot as a side effect, so every subsequent lookup
		// failed at the transport level with `err::BAD_SOURCE`).
		Folder dirBorrow(dir);
		if (last) {
			File file(etos::NO_SLOT);
			auto err2 = dirBorrow.open_file(
			    reinterpret_cast<const uint8_t *>(pathname), len, OpenFlagsBits::Read, &file
			);
			dirBorrow.release();
			ok = err2.is_ok();
			if (!ok) {
				if (!dirIsRoot)
					closeSlot(dir);
				*err = mapOpenErrno(err2);
				return UINT32_MAX;
			}
			nextSlot = file.release();
		} else {
			Folder folder(etos::NO_SLOT);
			auto err2 = dirBorrow.open_folder(
			    reinterpret_cast<const uint8_t *>(pathname), len, &folder
			);
			dirBorrow.release();
			ok = err2.is_ok();
			if (!ok) {
				if (!dirIsRoot)
					closeSlot(dir);
				*err = mapOpenErrno(err2);
				return UINT32_MAX;
			}
			nextSlot = folder.release();
		}

		if (!dirIsRoot)
			closeSlot(dir);

		if (last)
			return nextSlot;

		dir = nextSlot;
		dirIsRoot = false;
		pathname = slash + 1;
	}
}

// Like `resolvePathLocked`, but always resolves the *last* path component as
// a `Folder` (via `open_folder`) rather than switching to `open_file` at the
// leaf — what `OpenDir` needs (a directory listing can only ever come from a
// `Folder`'s own `List()`), whereas `resolvePathLocked` exists for `Open`,
// which always wants a `File`. Kept as its own function rather than adding a
// "resolve as folder" flag to `resolvePathLocked`: that function is already
// covered by the fsdemo/init-boot path and isn't worth risking a regression
// in for this addition.
uint32_t resolveFolderPathLocked(const char *pathname, int *err) {
	if (!ensureRootLocked()) {
		*err = ENOENT;
		return UINT32_MAX;
	}
	pathname = skipDotSlash(pathname);
	if (*pathname == '\0') {
		// The bare root itself — hand back a fresh, independently-owned dup of
		// `rootFolderSlot` rather than that persistent slot directly, so the
		// caller (OpenDir) can close it like any other resolved folder without
		// tearing down the cached root.
		Folder rootBorrow(rootFolderSlot);
		Folder dup = rootBorrow.try_clone();
		rootBorrow.release();
		if (dup.slot() == etos::NO_SLOT) {
			*err = EIO;
			return UINT32_MAX;
		}
		return dup.release();
	}

	uint32_t dir = rootFolderSlot;
	bool dirIsRoot = true;

	while (true) {
		const char *slash = pathname;
		while (*slash != '\0' && *slash != '/')
			slash++;
		size_t len = static_cast<size_t>(slash - pathname);
		slash = (*slash == '/') ? slash : nullptr;
		bool last = (slash == nullptr) || slash[1] == '\0';

		Folder dirBorrow(dir);
		Folder folder(etos::NO_SLOT);
		auto err2 = dirBorrow.open_folder(reinterpret_cast<const uint8_t *>(pathname), len, &folder);
		dirBorrow.release();
		if (!err2.is_ok()) {
			if (!dirIsRoot)
				closeSlot(dir);
			*err = mapOpenErrno(err2);
			return UINT32_MAX;
		}
		uint32_t nextSlot = folder.release();
		if (!dirIsRoot)
			closeSlot(dir);

		if (last)
			return nextSlot;

		dir = nextSlot;
		dirIsRoot = false;
		pathname = slash + 1;
	}
}


// Walk to the folder that holds the last component of `pathname` and return a
// freshly-owned slot for it (the caller closes it), with `*leaf`/`*leafLen`
// naming that last component (trailing slashes excluded). What every
// operation that creates, removes or replaces a *name* needs, as opposed to
// `resolvePathLocked`, which resolves all the way to a `File`.
uint32_t resolveParentLocked(const char *pathname, const char **leaf, size_t *leafLen, int *err) {
	if (!ensureRootLocked()) {
		*err = ENOENT;
		return UINT32_MAX;
	}
	pathname = skipDotSlash(pathname);
	if (*pathname == '\0') {
		*err = EINVAL; // the root itself has no parent to name it in
		return UINT32_MAX;
	}

	// Start from an owned dup of the root so every folder slot this walk holds
	// is uniformly ours to close.
	Folder rootBorrow(rootFolderSlot);
	Folder dup = rootBorrow.try_clone();
	rootBorrow.release();
	if (dup.slot() == etos::NO_SLOT) {
		*err = EIO;
		return UINT32_MAX;
	}
	uint32_t dir = dup.release();

	while (true) {
		const char *slash = pathname;
		while (*slash != '\0' && *slash != '/')
			slash++;
		size_t len = static_cast<size_t>(slash - pathname);
		const char *after = slash;
		while (*after == '/')
			after++;
		if (*after == '\0') {
			*leaf = pathname;
			*leafLen = len;
			return dir;
		}

		Folder dirBorrow(dir);
		Folder folder(etos::NO_SLOT);
		auto err2 = dirBorrow.open_folder(reinterpret_cast<const uint8_t *>(pathname), len, &folder);
		dirBorrow.release();
		closeSlot(dir);
		if (!err2.is_ok()) {
			*err = mapOpenErrno(err2);
			return UINT32_MAX;
		}
		dir = folder.release();
		pathname = after;
	}
}

// Errno for a failed mutating call, from the declared per-method error enums
// (idl/fs.idl). Transport failures are EIO.
int mapMutErrno(const etos_idl::CallError<FolderCreateFileError> &e) {
	if (e.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (e.app) {
	case FolderCreateFileError::AlreadyExists: return EEXIST;
	case FolderCreateFileError::InvalidName: return EINVAL;
	case FolderCreateFileError::ReadOnly: return EROFS;
	case FolderCreateFileError::NoSpace: return ENOSPC;
	default: return EIO;
	}
}
int mapMutErrno(const etos_idl::CallError<FolderCreateFolderError> &e) {
	if (e.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (e.app) {
	case FolderCreateFolderError::AlreadyExists: return EEXIST;
	case FolderCreateFolderError::InvalidName: return EINVAL;
	case FolderCreateFolderError::ReadOnly: return EROFS;
	case FolderCreateFolderError::NoSpace: return ENOSPC;
	default: return EIO;
	}
}
int mapMutErrno(const etos_idl::CallError<FolderRemoveError> &e) {
	if (e.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (e.app) {
	case FolderRemoveError::NotFound: return ENOENT;
	case FolderRemoveError::InvalidName: return EINVAL;
	case FolderRemoveError::ReadOnly: return EROFS;
	case FolderRemoveError::NotEmpty: return ENOTEMPTY;
	default: return EIO;
	}
}
int mapMutErrno(const etos_idl::CallError<FileWriteAtError> &e) {
	if (e.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (e.app) {
	case FileWriteAtError::ReadOnly: return EBADF; // fd was not opened for writing
	case FileWriteAtError::NoSpace: return ENOSPC;
	default: return EIO;
	}
}
int mapMutErrno(const etos_idl::CallError<FileTruncateError> &e) {
	if (e.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (e.app) {
	case FileTruncateError::ReadOnly: return EBADF;
	case FileTruncateError::NoSpace: return ENOSPC;
	default: return EIO;
	}
}
int mapMutErrno(const etos_idl::CallError<FolderRenameError> &e) {
	if (e.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (e.app) {
	case FolderRenameError::NotFound: return ENOENT;
	case FolderRenameError::InvalidName: return EINVAL;
	case FolderRenameError::ReadOnly: return EROFS;
	case FolderRenameError::NotEmpty: return ENOTEMPTY;
	case FolderRenameError::NoSpace: return ENOSPC;
	case FolderRenameError::IsAFolder: return EISDIR;
	case FolderRenameError::NotAFolder: return ENOTDIR;
	default: return EIO;
	}
}
int mapOpenFileErrno(const etos_idl::CallError<FolderOpenFileError> &e) {
	if (e.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (e.app) {
	case FolderOpenFileError::NotAFile: return EISDIR;
	case FolderOpenFileError::InvalidName: return EINVAL;
	case FolderOpenFileError::NotFound: return ENOENT;
	default: return EIO;
	}
}

} // namespace

void Sysdeps<LibcPanic>::operator()() {
	sysdep<LibcLog>("!!! mlibc panic !!!");
	sysdep<Exit>(-1);
	__builtin_trap();
}

void Sysdeps<LibcLog>::operator()(const char *msg) {
	etos::syscall(
	    etos::dispatch(etos::GLOBAL, etos::CALL_SERIAL_LOG, 0),
	    reinterpret_cast<uint64_t>(msg),
	    strlen(msg)
	);
	etos::syscall(
	    etos::dispatch(etos::GLOBAL, etos::CALL_SERIAL_LOG, 0), reinterpret_cast<uint64_t>("\n"), 1
	);
}

int Sysdeps<Isatty>::operator()(int fd) {
	(void)fd;
	// stdout is the console pipe; treat every fd as a tty so stdio
	// line-buffers instead of trying to stat anything.
	return 0;
}

int Sysdeps<Write>::operator()(int fd, void const *buf, size_t size, ssize_t *ret) {
	// There is no stderr object: both fd 1 and fd 2 map to the STDOUT write
	// pipe (see etos::STDERR_FD for why fd 2 is not simply rejected). Any
	// other fd is looked up in the filesystem offset table (see
	// resolvePathLocked).
	if (fd != static_cast<int>(etos::STDOUT) && fd != etos::STDERR_FD) {
		fsLock.lock();
		OffsetEntry *entry = findEntryLocked(fd);
		if (!entry) {
			fsLock.unlock();
			return EBADF;
		}
		uint64_t offset = entry->offset;
		bool append = entry->append;
		fsLock.unlock();

		File file(static_cast<uint32_t>(fd));
		int result = 0;
		if (append) {
			uint64_t end = 0;
			if (!file.size(&end).is_ok())
				result = EIO;
			else
				offset = end;
		}
		// One request per chunk: the server's receive buffer is finite
		// (idl/fs.idl), so a big write is a sequence of bounded WriteAt calls.
		constexpr size_t CHUNK = 64 * 1024;
		auto src = static_cast<const uint8_t *>(buf);
		size_t done = 0;
		while (result == 0 && done < size) {
			size_t n = size - done < CHUNK ? size - done : CHUNK;
			uint64_t wrote = 0;
			auto err = file.write_at(offset + done, src + done, n, &wrote);
			if (!err.is_ok()) {
				result = mapMutErrno(err);
				break;
			}
			if (wrote == 0) {
				result = EIO;
				break;
			}
			done += static_cast<size_t>(wrote);
		}
		file.release(); // ownership of fd stays in offsetTable, not this temporary
		if (done == 0 && result != 0)
			return result;

		fsLock.lock();
		entry = findEntryLocked(fd);
		if (entry)
			entry->offset = offset + done;
		fsLock.unlock();
		*ret = static_cast<ssize_t>(done); // a partial write reports what landed
		return 0;
	}
	auto p = static_cast<const uint8_t *>(buf);
	size_t written = 0;
	while (written < size) {
		// `WritePipe::write` retries internally (via `object_call_retrying`)
		// while the pipe (or the user-space Tty behind it) reports
		// TARGET_NOT_READY, so no separate poll-then-write loop is needed
		// here — see etos_idl_runtime.hpp's `object_call_retrying`.
		WritePipe stdout_(etos::STDOUT);
		uint32_t n = 0;
		auto err = stdout_.write(p + written, size - written, &n);
		stdout_.release(); // STDOUT is a borrowed, persistent slot — never close it
		if (!err.is_ok())
			return EIO;
		written += n;
	}
	*ret = static_cast<ssize_t>(written);
	return 0;
}

int Sysdeps<Read>::operator()(int fd, void *buf, unsigned long size, long *ret) {
	// fd 0 maps to the STDIN read pipe. Any other fd is a file opened via
	// Sysdeps<Open>, read positionally at its tracked offset.
	if (fd != etos::STDIN) {
		fsLock.lock();
		OffsetEntry *entry = findEntryLocked(fd);
		if (!entry) {
			fsLock.unlock();
			return EBADF;
		}
		uint64_t offset = entry->offset;
		fsLock.unlock();

		File file(static_cast<uint32_t>(fd));
		size_t readLen = 0;
		auto err = file.read_at(offset, size, static_cast<uint8_t *>(buf), size, &readLen);
		file.release(); // ownership of fd stays in offsetTable, not this temporary
		if (!err.is_ok())
			return EIO;

		fsLock.lock();
		entry = findEntryLocked(fd);
		if (entry)
			entry->offset += readLen;
		fsLock.unlock();

		*ret = static_cast<long>(readLen);
		return 0;
	}
	while (true) {
		// `ReadPipe::read` retries internally while the pipe reports
		// TARGET_NOT_READY (see `Write`'s matching comment above), so no
		// separate poll step is needed.
		ReadPipe stdin_(etos::STDIN);
		size_t readLen = 0;
		auto err = stdin_.read(static_cast<uint8_t *>(buf), size, &readLen);
		stdin_.release(); // STDIN is a borrowed, persistent slot — never close it
		if (!err.is_ok())
			return EIO;
		if (readLen == 0 && size > 0)
			continue; // spurious wakeup with no data: poll again
		*ret = static_cast<long>(readLen);
		return 0;
	}
}

int Sysdeps<TcbSet>::operator()(void *pointer) {
	// On x86_64 the FS base is the Tcb pointer itself (no offset).
	auto r = etos::syscall(
	    etos::dispatch(etos::GLOBAL, etos::CALL_SET_FS_BASE, 0),
	    reinterpret_cast<uint64_t>(pointer)
	);
	if (r.err != 0)
		return EINVAL;
	return 0;
}

int Sysdeps<AnonAllocate>::operator()(size_t size, void **pointer) {
	uint64_t pages = (size + 0xFFF) >> 12;
	Process self(etos::SELF_PROC);
	uint64_t addr = 0;
	auto err = self.map_anon(pages, 0, MemPermBits::Read | MemPermBits::Write, &addr);
	self.release(); // SELF_PROC is a borrowed, persistent slot — never close it
	if (!err.is_ok() || addr == UINT64_MAX)
		return ENOMEM;
	// The kernel zeroes fresh frames, as mlibc requires.
	*pointer = reinterpret_cast<void *>(addr);
	return 0;
}

int Sysdeps<AnonFree>::operator()(void *pointer, unsigned long size) {
	uint64_t pages = (size + 0xFFF) >> 12;
	Process self(etos::SELF_PROC);
	self.unmap(reinterpret_cast<uint64_t>(pointer), pages);
	self.release(); // SELF_PROC is a borrowed, persistent slot — never close it
	return 0;
}

int Sysdeps<Seek>::operator()(int fd, off_t offset, int whence, off_t *new_offset) {
	fsLock.lock();
	OffsetEntry *entry = findEntryLocked(fd);
	if (!entry) {
		fsLock.unlock();
		return (fd == etos::STDIN || fd == etos::STDOUT || fd == etos::STDERR_FD)
		           ? ESPIPE
		           : EBADF;
	}

	uint64_t base;
	switch (whence) {
	case SEEK_SET:
		base = 0;
		break;
	case SEEK_CUR:
		base = entry->offset;
		break;
	case SEEK_END: {
		fsLock.unlock();
		File file(static_cast<uint32_t>(fd));
		uint64_t fileSize = 0;
		auto err = file.size(&fileSize);
		file.release(); // ownership of fd stays in offsetTable, not this temporary
		if (!err.is_ok())
			return EIO;
		fsLock.lock();
		entry = findEntryLocked(fd);
		if (!entry) {
			fsLock.unlock();
			return EBADF;
		}
		base = fileSize;
		break;
	}
	default:
		fsLock.unlock();
		return EINVAL;
	}

	int64_t result = static_cast<int64_t>(base) + offset;
	if (result < 0) {
		fsLock.unlock();
		return EINVAL;
	}
	entry->offset = static_cast<uint64_t>(result);
	*new_offset = static_cast<off_t>(entry->offset);
	fsLock.unlock();
	return 0;
}

void Sysdeps<Exit>::operator()(int status) {
	// ExitProcess takes no status yet; it is dropped here.
	(void)status;
	etos::syscall(etos::dispatch(etos::GLOBAL, etos::CALL_EXIT_PROCESS, 0));
	__builtin_unreachable();
}

int Sysdeps<Close>::operator()(int fd) {
	// stdin/stdout/self-proc are not individually closeable through this call
	// (matches Isatty's blanket tty treatment above).
	if (fd == etos::STDIN || fd == etos::STDOUT || fd == etos::STDERR_FD ||
	    fd == static_cast<int>(etos::SELF_PROC))
		return 0;

	// A directory "fd" (see the "directories: OpenDir/ReadEntries" section
	// above) is never a real object slot, so it must be checked, and freed,
	// separately from the real-slot path below (which would otherwise try to
	// `closeSlot()` a synthetic fd number that names no real object).
	fsLock.lock();
	if (DirEntryHandle *dirEntry = findDirEntryLocked(fd)) {
		uint32_t streamSlot = dirEntry->dirStreamSlot;
		dirEntry->used = false;
		fsLock.unlock();
		closeSlot(streamSlot);
		return 0;
	}

	OffsetEntry *entry = findEntryLocked(fd);
	if (!entry) {
		fsLock.unlock();
		return EBADF;
	}
	entry->used = false;
	fsLock.unlock();

	closeSlot(static_cast<uint32_t>(fd));
	return 0;
}
// FutexWake/FutexWait are implemented in generic/futex.cpp.

// ── directories: OpenDir/ReadEntries ─────────────────────────────────────
//
// Backs opendir()/readdir() (mlibc's generic options/posix/generic/
// dirent.cpp) on top of idl/fs.idl's Folder.List() -> DirStream.Next()
// capability, the same real, server-implemented (kernel-native initfs,
// fatd, rootfsd) protocol resolvePathLocked/Open already use for files.
// `readdir()` calls `ReadEntries` to refill its own internal 2048-byte
// buffer whenever it runs out of already-decoded entries, so entries don't
// need to be produced one at a time all the way up to libc's caller — but
// on the wire there both is, and can only be, one DirStream.Next() RPC per
// entry (see idl/fs.idl's own header comment on why List() returns a
// DirStream instead of a batch reply), so this loops calling Next() until
// either the caller's buffer is full or the stream reports DirIterDone.
int Sysdeps<OpenDir>::operator()(const char *path, int *fd) {
	fsLock.lock();
	int err = 0;
	uint32_t folderSlot = resolveFolderPathLocked(path, &err);
	if (folderSlot == UINT32_MAX) {
		fsLock.unlock();
		return err;
	}

	Folder folderBorrow(folderSlot);
	DirStream stream(etos::NO_SLOT);
	auto err2 = folderBorrow.list(&stream);
	folderBorrow.release();
	closeSlot(folderSlot); // the folder slot itself isn't needed once we have its DirStream

	if (!err2.is_ok()) {
		fsLock.unlock();
		return EIO; // Folder.List() declares no App error today (idl/fs.idl)
	}

	for (auto &e : dirTable) {
		if (!e.used) {
			e.used = true;
			e.dirStreamSlot = stream.release();
			e.fd = DIR_FD_BASE + static_cast<uint32_t>(&e - dirTable);
			*fd = static_cast<int>(e.fd);
			fsLock.unlock();
			return 0;
		}
	}
	fsLock.unlock();
	return EMFILE; // `stream`'s destructor closes its slot: no dirTable entry took it
}

int Sysdeps<ReadEntries>::operator()(int handle, void *buffer, size_t max_size, size_t *bytes_read) {
	fsLock.lock();
	DirEntryHandle *entry = findDirEntryLocked(handle);
	if (!entry) {
		fsLock.unlock();
		return EBADF;
	}
	uint32_t streamSlot = entry->dirStreamSlot;
	fsLock.unlock();

	size_t used = 0;
	uint8_t *out = static_cast<uint8_t *>(buffer);
	while (used + sizeof(struct dirent) <= max_size) {
		DirStream streamBorrow(streamSlot);
		DirEntryInfo info{};
		uint8_t nameBuf[__MLIBC_NAME_MAX + 1];
		size_t nameLen = 0;
		auto err = streamBorrow.next(&info, nameBuf, sizeof(nameBuf), &nameLen);
		streamBorrow.release();
		if (!err.is_ok())
			break; // DirIterDone (the only declared error) -- end of directory

		if (nameLen > __MLIBC_NAME_MAX)
			nameLen = __MLIBC_NAME_MAX; // defensive: server should never send more
		auto *ent = reinterpret_cast<struct dirent *>(out + used);
		// etos has no real inode numbers; a fixed non-zero value keeps any
		// caller that (wrongly, but commonly) skips d_ino==0 entries working.
		ent->d_ino = 1;
		// The real iteration cursor lives server-side in the DirStream, not
		// in a seek offset a client could round-trip back in -- there's
		// nothing meaningful to put here.
		ent->d_off = 0;
		ent->d_reclen = static_cast<reclen_t>(sizeof(struct dirent));
		ent->d_type = info.is_dir ? DT_DIR : DT_REG;
		memcpy(ent->d_name, nameBuf, nameLen);
		ent->d_name[nameLen] = '\0';
		used += sizeof(struct dirent);
	}
	*bytes_read = used;
	return 0;
}

// Opens (and with O_CREAT creates) a file on the process's FS-slot FileSystem
// (well-known slot `etos::FS`, handed to `run`-spawned processes by init's
// `cmd_run`): the root filesystem rootfsd serves, which forwards creation and
// removal to the volume underneath and answers READ_ONLY for the merged
// initfs directories. The returned fd *is* the freshly opened File's object
// slot (see the "filesystem: fd table + path resolution" section above).
int Sysdeps<Open>::operator()(const char *pathname, int flags, mode_t mode, int *fd) {
	(void)mode;
	int acc = flags & O_ACCMODE;
	bool wantWrite = acc == O_WRONLY || acc == O_RDWR;

	fsLock.lock();
	int err = 0;
	uint32_t slot;
	if (!wantWrite && !(flags & (O_CREAT | O_TRUNC))) {
		slot = resolvePathLocked(pathname, &err);
	} else {
		slot = UINT32_MAX;
		const char *leaf = nullptr;
		size_t leafLen = 0;
		uint32_t parent = resolveParentLocked(pathname, &leaf, &leafLen, &err);
		if (parent != UINT32_MAX) {
			auto name = reinterpret_cast<const uint8_t *>(leaf);
			OpenFlags of = OpenFlagsBits::Read | (wantWrite ? OpenFlagsBits::Write : 0);
			Folder dir(parent); // owned: closed when `dir` goes out of scope
			File file(etos::NO_SLOT);
			bool opened = false;
			if (flags & O_CREAT) {
				auto cerr = dir.create_file(name, leafLen, of, &file);
				if (cerr.is_ok()) {
					opened = true;
				} else if (cerr.kind == etos_idl::ErrKind::App &&
				           cerr.app == FolderCreateFileError::AlreadyExists && !(flags & O_EXCL)) {
					// Existing file: fall through to a plain open.
				} else {
					err = mapMutErrno(cerr);
					goto done;
				}
			}
			if (!opened) {
				auto oerr = dir.open_file(name, leafLen, of, &file);
				if (!oerr.is_ok()) {
					err = mapOpenFileErrno(oerr);
					goto done;
				}
			}
			if (wantWrite && (flags & O_TRUNC) && !(flags & O_CREAT && opened)) {
				auto terr = file.truncate(0);
				if (!terr.is_ok()) {
					err = mapMutErrno(terr);
					goto done;
				}
			}
			slot = file.release();
		done:;
		}
	}
	if (slot == UINT32_MAX) {
		fsLock.unlock();
		return err;
	}

	OffsetEntry *entry = nullptr;
	for (auto &e : offsetTable) {
		if (!e.used) {
			entry = &e;
			break;
		}
	}
	if (!entry) {
		fsLock.unlock();
		closeSlot(slot);
		return EMFILE;
	}
	entry->used = true;
	entry->fd = slot;
	entry->offset = 0;
	entry->append = (flags & O_APPEND) != 0;
	fsLock.unlock();

	*fd = static_cast<int>(slot);
	return 0;
}

// Practically required for buffered stdio (fstat-based block-size probing)
// even though it isn't in mlibc's hard-mandatory sysdep list.
int Sysdeps<Stat>::operator()(fsfd_target fsfdt, int fd, const char *path, int flags, struct stat *statbuf) {
	(void)flags;
	uint32_t slot;
	bool opened = false;

	if (fsfdt == fsfd_target::fd) {
		slot = static_cast<uint32_t>(fd);
	} else if (fsfdt == fsfd_target::path) {
		fsLock.lock();
		int err = 0;
		slot = resolvePathLocked(path, &err);
		if (slot == UINT32_MAX) {
			// Not a real bug in resolvePathLocked: a `File` object can never
			// represent a directory on etos (see fatd's open_file_blocking,
			// which rejects a directory entry with NotAFile, and the
			// kernel-native initfs's equivalent), so this always fails for a
			// directory path. Try resolving it as a folder instead before
			// giving up -- there's no Folder.Stat() RPC to ask for real
			// metadata (idl/fs.idl declares none), so this synthesizes a
			// minimal directory stat once resolution itself succeeds. Needed
			// for stat()/lstat() on "." (or any directory) to work at all:
			// found via busybox's `ls`, which stats its target before ever
			// calling opendir() and silently failed here every time.
			int folderErr = 0;
			uint32_t folderSlot = resolveFolderPathLocked(path, &folderErr);
			fsLock.unlock();
			if (folderSlot == UINT32_MAX)
				return err; // report the original file-resolution error
			closeSlot(folderSlot);
			memset(statbuf, 0, sizeof(*statbuf));
			statbuf->st_mode = S_IFDIR | 0755;
			statbuf->st_nlink = 1;
			return 0;
		}
		fsLock.unlock();
		opened = true;
	} else {
		return ENOSYS;
	}

	File file(slot);
	FileStat st{};
	auto err = file.stat(&st);
	file.release(); // ownership of slot stays with the caller (fd or a one-shot path open)

	int result = 0;
	if (!err.is_ok()) {
		result = EIO;
	} else {
		memset(statbuf, 0, sizeof(*statbuf));
		statbuf->st_size = static_cast<off_t>(st.size);
		statbuf->st_mode = (st.is_dir ? S_IFDIR | 0755 : S_IFREG | 0644);
		statbuf->st_nlink = 1;
	}

	if (opened)
		closeSlot(slot);
	return result;
}
// Only the anonymous case is implemented — etos has no real files to back a
// mapping with ("no file implementation, everything is a pipe/tty", see
// Open/Seek above). This exists because mlibc's own internal allocator
// (options/internal/generic/allocator.cpp's MemoryAllocator, used e.g. for
// large/growth allocations distinct from the process's regular malloc) goes
// through VmMap directly rather than AnonAllocate for every anonymous
// mapping it makes, regardless of size — so leaving this a hard stub aborts
// the process the first time that allocator needs to grow, which in
// practice happens under large enough workloads (observed: Mesa's GLSL
// compiler).
//
// etos's Proc.MapAnon has no PROT_NONE / lazily-committed-region
// concept (freshly mapped pages are always immediately backed) and no
// MAP_FIXED support for re-mapping part of an existing region with
// different permissions. MemoryAllocator::allocate's two-call pattern — (1)
// reserve pg_size+2*pageSize as PROT_NONE, (2) MAP_FIXED a
// PROT_READ|PROT_WRITE sub-range of it, excluding one guard page — is
// approximated rather than reproduced exactly: call (1) just performs a
// real mapping of the requested size (there is no way to make it truly
// PROT_NONE — see below), and call (2) (recognized by `addr` being non-null
// and `flags` containing MAP_FIXED) issues a real `Proc.Mprotect` over that
// same range instead of a fresh mapping, applying `prot`'s *new*
// permissions to it (same call `Sysdeps<VmProtect>` below makes for a
// standalone `mprotect()`). This isn't just a guard-page nicety: callers
// that legitimately reserve a range at reduced permissions and commit it to
// something wider later (e.g. DPDK's `eal_get_virtual_area`, which reserves
// with `PROT_NONE` then `MAP_FIXED`-commits the whole thing to
// `PROT_READ|PROT_WRITE`) would otherwise silently keep call (1)'s
// permissions forever and fault the first time they actually use the
// memory — no-op'ing this call was only ever safe for callers (mlibc's own
// allocator included) that happen to already request full access in call
// (1), papering over the missing PROT_NONE support rather than genuinely
// not needing call (2) to do anything.
//
// `prot` genuinely maps to the initial permissions now — PROT_EXEC included:
// unlike a `Memory` object, anonymous memory's permission ceiling is
// unrestricted, so a later `mprotect` can still move a Read+Write mapping
// to Read+Execute (the classic JIT allocate/write/finalize pattern) even if
// `prot` didn't ask for PROT_EXEC up front.
int Sysdeps<VmMap>::operator()(void *addr, size_t length, int prot, int flags, int fd, off_t offset, void **window) {
	(void)offset;
	if (fd != -1 || !(flags & MAP_ANONYMOUS))
		return ENOTSUP; // no file-backed mmap on etos

	MemPerm perms = MemPermBits::Read;
	if (prot & PROT_WRITE)
		perms |= MemPermBits::Write;
	if (prot & PROT_EXEC)
		perms |= MemPermBits::Execute;

	if (addr != nullptr && (flags & MAP_FIXED)) {
		// "Commit" call over an already-mapped region from a prior
		// anonymous call (see comment above): actually apply the new
		// permissions via mprotect rather than assuming call (1) already
		// granted them.
		uint64_t fixed_pages = (length + 0xFFF) >> 12;
		Process fixed_self(etos::SELF_PROC);
		auto protErr = fixed_self.mprotect(reinterpret_cast<uintptr_t>(addr), fixed_pages, perms);
		fixed_self.release(); // SELF_PROC is a borrowed, persistent slot — never close it
		if (!protErr.is_ok())
			return EACCES;
		*window = addr;
		return 0;
	}

	uint64_t pages = (length + 0xFFF) >> 12;
	Process self(etos::SELF_PROC);
	uint64_t mapped = 0;
	auto err = self.map_anon(pages, 0, perms, &mapped);
	self.release(); // SELF_PROC is a borrowed, persistent slot — never close it
	if (!err.is_ok()) {
		if (err.kind == etos_idl::ErrKind::App)
			return EACCES; // Write+Execute requested together
		return EIO; // unexpected transport-level failure
	}
	if (mapped == UINT64_MAX)
		return ENOMEM;
	*window = reinterpret_cast<void *>(mapped);
	return 0;
}
// mlibc's own call sites (frigg's slab-pool huge-object free, file_window,
// the debug allocator) always unmap exactly what they mapped, so any
// declared `RegionError` here means the range wasn't (fully) mapped to begin
// with — a real error, not a partial success to tolerate.
int Sysdeps<VmUnmap>::operator()(void *pointer, size_t length) {
	auto addr = reinterpret_cast<uintptr_t>(pointer);
	if (!pointer || (addr & 0xFFF) != 0)
		return EINVAL;

	uint64_t pages = (length + 0xFFF) >> 12;
	Process self(etos::SELF_PROC);
	auto err = self.unmap(addr, pages);
	self.release(); // SELF_PROC is a borrowed, persistent slot — never close it
	if (!err.is_ok())
		return EINVAL;
	return 0;
}
// Every current caller of Mprotect (ld.so's RELRO-style "tighten after
// relocation" in options/rtld/generic/linker.cpp, and JIT memory managers
// flipping a just-written code section from RW to RX) reprotects exactly the
// range it already owns, so any declared `RegionError` here means that range
// wasn't (fully) mapped — a real error, not a partial success to tolerate.
int Sysdeps<VmProtect>::operator()(void *pointer, size_t length, int prot) {
	auto addr = reinterpret_cast<uintptr_t>(pointer);
	if (!pointer || (addr & 0xFFF) != 0)
		return EINVAL;

	MemPerm perms = MemPermBits::Read;
	if (prot & PROT_WRITE)
		perms |= MemPermBits::Write;
	if (prot & PROT_EXEC)
		perms |= MemPermBits::Execute;

	uint64_t pages = (length + 0xFFF) >> 12;
	Process self(etos::SELF_PROC);
	auto err = self.mprotect(addr, pages, perms);
	self.release(); // SELF_PROC is a borrowed, persistent slot — never close it
	if (!err.is_ok())
		return EACCES;
	return 0;
}
// ClockGet is implemented in generic/clock.cpp.

// Backs sleep()/usleep()/nanosleep(). etos's `Sleep` global call (see
// etos::CALL_SLEEP, already used the same way by generic/futex.cpp's
// watchdog thread) takes whole milliseconds and always blocks for the
// full duration -- there is no signal-delivery mechanism on etos that
// could interrupt it early, so unlike a POSIX nanosleep() this can never
// return a nonzero "time remaining": round the requested (secs, nanos) up
// to the nearest whole millisecond (so a caller never sleeps for *less*
// than it asked for) and always report zero remaining on return.
int Sysdeps<Sleep>::operator()(time_t *secs, long *nanos) {
	uint64_t ms = static_cast<uint64_t>(*secs) * 1000;
	ms += (static_cast<uint64_t>(*nanos) + 999999) / 1000000;

	etos::syscall(etos::dispatch(etos::GLOBAL, etos::CALL_SLEEP, 0), ms);

	*secs = 0;
	*nanos = 0;
	return 0;
}

// etos has no UNIX-style user/group accounts or process-id numbering yet --
// every process is just a capability-holding object, not a numbered entry in
// a process table. These are needed because some library code (e.g. Mesa's
// llvmpipe/LLVM stack, once linked in) calls geteuid()/getpid() unconditionally
// on general init paths, not because anything here relies on real values.
// Returning a fixed pid and uid/gid 0 ("root") is the correct stand-in until
// etos grows real multi-user semantics, not a workaround for a missing
// syscall.
pid_t Sysdeps<GetPid>::operator()() {
	return 1;
}
uid_t Sysdeps<GetUid>::operator()() {
	return 0;
}
uid_t Sysdeps<GetEuid>::operator()() {
	return 0;
}
gid_t Sysdeps<GetGid>::operator()() {
	return 0;
}
gid_t Sysdeps<GetEgid>::operator()() {
	return 0;
}

// etos has no cross-process signal-delivery mechanism at all yet (see
// GetPid's comment on the fixed pid=1 stand-in) — but `raise(sig)`
// (self-signal, e.g. a handler re-raising the signal it caught to die with
// the "right" status) is common enough in otherwise single-process tools
// that leaving this a hard link failure would block them outright. Only the
// well-known self-pid case is handled, and only for the signals whose
// default action is process termination: map those to etos's real process
// exit. Any other target/signal is a no-op success — there's no other
// process to signal, and no delivery mechanism to fail to honor.
int Sysdeps<Kill>::operator()(pid_t pid, int sig) {
	if (pid == 1) {
		switch (sig) {
		case SIGKILL:
		case SIGTERM:
		case SIGABRT:
		case SIGQUIT:
		case SIGINT:
		case SIGHUP:
			etos::syscall(etos::dispatch(etos::GLOBAL, etos::CALL_EXIT_PROCESS, 0));
			__builtin_unreachable();
		default:
			break;
		}
	}
	return 0;
}

// Fixed stand-in values, same convention as GetPid/GetUid/GetGid above:
// etos has no real per-boot kernel version/hostname reporting wired up yet,
// so this is honest static content rather than a workaround for a missing
// syscall — busybox's `uname` (and anything else calling uname(2)) needs
// *a* successful response more than it needs a real one.
int Sysdeps<Uname>::operator()(struct utsname *buf) {
	auto fill = [](char *dst, size_t cap, const char *src) {
		size_t len = strlen(src);
		if (len >= cap)
			len = cap - 1;
		memcpy(dst, src, len);
		dst[len] = 0;
	};
	fill(buf->sysname, sizeof(buf->sysname), "etos");
	fill(buf->nodename, sizeof(buf->nodename), "etos");
	fill(buf->release, sizeof(buf->release), "0.1.0");
	fill(buf->version, sizeof(buf->version), "etos");
	fill(buf->machine, sizeof(buf->machine), "x86_64");
#if defined(_GNU_SOURCE)
	fill(buf->domainname, sizeof(buf->domainname), "");
#else
	fill(buf->__domainname, sizeof(buf->__domainname), "");
#endif
	return 0;
}


// ── write-side path operations ───────────────────────────────────────────────
//
// All are `Folder` operations on the parent of the named entry
// (idl/fs.idl); etos has no per-process cwd, so every path is relative to the
// FS root and `AT_FDCWD` is the only directory fd accepted.

int Sysdeps<Ftruncate>::operator()(int fd, size_t size) {
	fsLock.lock();
	bool known = findEntryLocked(fd) != nullptr;
	fsLock.unlock();
	if (!known)
		return EBADF;
	File file(static_cast<uint32_t>(fd));
	auto err = file.truncate(size);
	file.release(); // ownership of fd stays in offsetTable
	return err.is_ok() ? 0 : mapMutErrno(err);
}

int Sysdeps<Fsync>::operator()(int fd) {
	// Every `WriteAt` is already carried through to the block device before it
	// replies, so there is nothing buffered here to flush.
	fsLock.lock();
	bool known = findEntryLocked(fd) != nullptr;
	fsLock.unlock();
	return known ? 0 : EINVAL;
}

namespace {
int removeEntry(const char *path) {
	fsLock.lock();
	int err = 0;
	const char *leaf = nullptr;
	size_t leafLen = 0;
	uint32_t parent = resolveParentLocked(path, &leaf, &leafLen, &err);
	if (parent == UINT32_MAX) {
		fsLock.unlock();
		return err;
	}
	Folder dir(parent);
	auto rerr = dir.remove(reinterpret_cast<const uint8_t *>(leaf), leafLen);
	fsLock.unlock();
	return rerr.is_ok() ? 0 : mapMutErrno(rerr);
}
} // namespace

int Sysdeps<Unlinkat>::operator()(int dirfd, const char *path, int flags) {
	(void)flags; // AT_REMOVEDIR and plain unlink are both `Folder.Remove`
	if (dirfd != AT_FDCWD)
		return ENOSYS;
	return removeEntry(path);
}

int Sysdeps<Rmdir>::operator()(const char *path) {
	return removeEntry(path);
}

int Sysdeps<Mkdir>::operator()(const char *path, mode_t mode) {
	(void)mode;
	fsLock.lock();
	int err = 0;
	const char *leaf = nullptr;
	size_t leafLen = 0;
	uint32_t parent = resolveParentLocked(path, &leaf, &leafLen, &err);
	if (parent == UINT32_MAX) {
		fsLock.unlock();
		return err;
	}
	Folder dir(parent);
	Folder made(etos::NO_SLOT);
	auto cerr = dir.create_folder(reinterpret_cast<const uint8_t *>(leaf), leafLen, &made);
	fsLock.unlock();
	return cerr.is_ok() ? 0 : mapMutErrno(cerr);
}

int Sysdeps<Mkdirat>::operator()(int dirfd, const char *path, mode_t mode) {
	if (dirfd != AT_FDCWD)
		return ENOSYS;
	return sysdep<Mkdir>(path, mode);
}


// Positional I/O: like Read/Write but at a caller-supplied offset, leaving the
// fd's own offset untouched (File's RPCs are offset-explicit anyway).
int Sysdeps<Pread>::operator()(int fd, void *buf, size_t n, off_t off, ssize_t *bytes_read) {
	fsLock.lock();
	bool known = findEntryLocked(fd) != nullptr;
	fsLock.unlock();
	if (!known)
		return EBADF;
	File file(static_cast<uint32_t>(fd));
	size_t got = 0;
	auto err = file.read_at(static_cast<uint64_t>(off), n, static_cast<uint8_t *>(buf), n, &got);
	file.release(); // ownership of fd stays in offsetTable
	if (!err.is_ok())
		return EIO;
	*bytes_read = static_cast<ssize_t>(got);
	return 0;
}

int Sysdeps<Pwrite>::operator()(int fd, const void *buf, size_t n, off_t off, ssize_t *bytes_written) {
	fsLock.lock();
	bool known = findEntryLocked(fd) != nullptr;
	fsLock.unlock();
	if (!known)
		return EBADF;
	File file(static_cast<uint32_t>(fd));
	constexpr size_t CHUNK = 64 * 1024;
	auto src = static_cast<const uint8_t *>(buf);
	size_t done = 0;
	int result = 0;
	while (result == 0 && done < n) {
		size_t len = n - done < CHUNK ? n - done : CHUNK;
		uint64_t wrote = 0;
		auto err = file.write_at(static_cast<uint64_t>(off) + done, src + done, len, &wrote);
		if (!err.is_ok()) {
			result = mapMutErrno(err);
			break;
		}
		if (wrote == 0) {
			result = EIO;
			break;
		}
		done += static_cast<size_t>(wrote);
	}
	file.release();
	if (done == 0 && result != 0)
		return result;
	*bytes_written = static_cast<ssize_t>(done);
	return 0;
}


// `rename` is same-folder only (`Folder.Rename`, idl/fs.idl): both names must
// live in the same directory, otherwise `EXDEV` — the standard signal for
// callers to fall back to copy + unlink. Directories are compared by their
// normalised parent path: with no symlinks and no `..`, equal strings are
// exactly equal directories.
namespace {
// Length of the directory part of `path` after `skipDotSlash`, with the
// leaf's start in `*leafStart`. The parent is "" for a top-level name.
const char *normalisedStart(const char *path) { return skipDotSlash(path); }

bool sameParent(const char *a, const char *b) {
	a = normalisedStart(a);
	b = normalisedStart(b);
	auto lastSlash = [](const char *p, size_t *dirLen) {
		// Ignore trailing slashes, then find the last '/' before the leaf.
		size_t n = 0;
		while (p[n] != '\0')
			n++;
		while (n > 0 && p[n - 1] == '/')
			n--;
		size_t i = n;
		while (i > 0 && p[i - 1] != '/')
			i--;
		// Drop the slash run separating parent from leaf.
		size_t d = i;
		while (d > 0 && p[d - 1] == '/')
			d--;
		*dirLen = d;
	};
	size_t la = 0, lb = 0;
	lastSlash(a, &la);
	lastSlash(b, &lb);
	if (la != lb)
		return false;
	for (size_t i = 0; i < la; i++) {
		if (a[i] != b[i])
			return false;
	}
	return true;
}
} // namespace

int Sysdeps<Rename>::operator()(const char *path, const char *new_path) {
	if (!sameParent(path, new_path))
		return EXDEV;

	fsLock.lock();
	int err = 0;
	const char *oldLeaf = nullptr, *newLeaf = nullptr;
	size_t oldLen = 0, newLen = 0;
	uint32_t parent = resolveParentLocked(path, &oldLeaf, &oldLen, &err);
	if (parent == UINT32_MAX) {
		fsLock.unlock();
		return err;
	}
	// The parents are the same directory, so the second split only has to
	// produce the new leaf; its folder slot is released straight away.
	uint32_t parent2 = resolveParentLocked(new_path, &newLeaf, &newLen, &err);
	if (parent2 == UINT32_MAX) {
		closeSlot(parent);
		fsLock.unlock();
		return err;
	}
	closeSlot(parent2);

	Folder dir(parent); // owned: closed when `dir` goes out of scope
	// Both names travel in one buffer, back to back, with the split index sent
	// separately (idl/fs.idl: idlc carries one buffer parameter per method).
	uint8_t names[2 * (__MLIBC_NAME_MAX + 1)];
	if (oldLen > __MLIBC_NAME_MAX || newLen > __MLIBC_NAME_MAX) {
		fsLock.unlock();
		return ENAMETOOLONG;
	}
	memcpy(names, oldLeaf, oldLen);
	memcpy(names + oldLen, newLeaf, newLen);
	auto rerr = dir.rename(oldLen, names, oldLen + newLen);
	fsLock.unlock();
	return rerr.is_ok() ? 0 : mapMutErrno(rerr);
}

int Sysdeps<Renameat>::operator()(int olddirfd, const char *old_path, int newdirfd, const char *new_path) {
	if (olddirfd != AT_FDCWD || newdirfd != AT_FDCWD)
		return ENOSYS;
	return sysdep<Rename>(old_path, new_path);
}


// etos has no per-process working directory: every path is relative to the FS
// root (see `skipDotSlash`), so "the cwd" is always "/". LLVM's
// `sys::fs::current_path`/`make_absolute` (clang) call getcwd unconditionally.
int Sysdeps<GetCwd>::operator()(char *buffer, size_t size) {
	if (size < 2)
		return ERANGE;
	buffer[0] = '/';
	buffer[1] = '\0';
	return 0;
}

// Existence check only (there is no permission model): a path is accessible
// if it names a file or a folder.
int Sysdeps<Access>::operator()(const char *path, int mode) {
	(void)mode;
	fsLock.lock();
	int err = 0;
	uint32_t slot = resolvePathLocked(path, &err);
	if (slot == UINT32_MAX)
		slot = resolveFolderPathLocked(path, &err);
	fsLock.unlock();
	if (slot == UINT32_MAX)
		return err;
	closeSlot(slot);
	return 0;
}


// No resource limits exist on etos. The one answer that matters is the stack:
// clang's `ensureSufficientStack` reads RLIMIT_STACK to decide how deep it may
// recurse, and `run` gives a large-stack program 16 MiB (LARGE_STACK_SIZE_PAGES);
// everything else is unlimited.
int Sysdeps<GetRlimit>::operator()(int resource, struct rlimit *limit) {
	if (resource == RLIMIT_STACK) {
		limit->rlim_cur = 16ull * 1024 * 1024;
		limit->rlim_max = 16ull * 1024 * 1024;
	} else {
		limit->rlim_cur = RLIM_INFINITY;
		limit->rlim_max = RLIM_INFINITY;
	}
	return 0;
}

} // namespace mlibc
