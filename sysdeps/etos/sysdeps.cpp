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
// separate fd-allocation layer. The only extra state needed is the offset
// (etos's `File` RPCs are offset-explicit — `read_at`/`write_at` — not stream
// positioned like POSIX `read`/`write`) and `O_APPEND`. fd 0/1/2 are never real
// files (they're the stdin/stdout pipes and the self-Proc capability) so they
// never appear in this table.
//
// Paths: every `Dir` method of idl/fs.idl takes a whole relative path, so a
// POSIX path is normalised once (`normalizePath`) and handed to the process's
// root `Dir` in a single RPC. etos has no per-process cwd, so every path is
// relative to the root of the `FileSystem` at `etos::FS`, and the only
// `*at()` directory accepted is `AT_FDCWD`.
namespace {

struct SpinLock {
	void lock() {
		while (__atomic_test_and_set(&flag, __ATOMIC_ACQUIRE)) {
		}
	}
	void unlock() { __atomic_clear(&flag, __ATOMIC_RELEASE); }
	char flag = 0;
};

constexpr size_t MAX_OPEN_FILES = 32;

struct OffsetEntry {
	bool used = false;
	bool append = false;
	// The open mode, so a read on an O_WRONLY fd (or a write/ftruncate on an
	// O_RDONLY one) fails with POSIX's EBADF up front, rather than with the
	// EACCES the server's ACCESS_DENIED would map to.
	bool readable = false;
	bool writable = false;
	uint32_t fd = 0;
	uint64_t offset = 0;
};

SpinLock fsLock;
uint32_t rootDirSlot = etos::NO_SLOT; // lazily opened, guarded by fsLock
OffsetEntry offsetTable[MAX_OPEN_FILES];

// ── directories: OpenDir/ReadEntries (opendir/readdir) ─────────────────────
//
// Separate from `offsetTable` above: a directory has no byte offset to
// track (idl/fs.idl's `DirStream.Next()` is itself the whole iteration
// cursor, server-side), so the only per-open state is which `DirStream`
// object slot backs a given fd.
constexpr size_t MAX_OPEN_DIRS = 16;

struct DirEntryHandle {
	bool used = false;
	uint32_t fd = 0;
	uint32_t dirStreamSlot = etos::NO_SLOT;
};

DirEntryHandle dirTable[MAX_OPEN_DIRS];

// A directory "fd" here is never a real object-table slot (unlike a file
// fd, which *is* the File object's slot directly) — it's a synthetic index
// into `dirTable`. Offsetting by a large constant keeps it from ever colliding
// with a real slot number (small positive integers, assigned low-to-high by
// the kernel) so a caller passing a directory fd into a file-fd path (or vice
// versa) fails a lookup instead of aliasing some unrelated open file.
constexpr uint32_t DIR_FD_BASE = 0x40000000;

DirEntryHandle *findDirEntryLocked(int fd) {
	if (static_cast<uint32_t>(fd) < DIR_FD_BASE)
		return nullptr;
	uint32_t idx = static_cast<uint32_t>(fd) - DIR_FD_BASE;
	if (idx >= MAX_OPEN_DIRS || !dirTable[idx].used)
		return nullptr;
	return &dirTable[idx];
}

// Close an object slot, via the generated client's shared runtime.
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

// idl/fs.idl's one shared `FsError`, as an errno. A transport-level failure
// (the server is gone, the reply didn't fit) has no finer meaning: EIO.
template <typename E>
int fsErrno(const etos_idl::CallError<E> &err) {
	if (err.kind != etos_idl::ErrKind::App)
		return EIO;
	switch (err.app) {
	case FsError::AccessDenied: return EACCES;
	case FsError::AlreadyExists: return EEXIST;
	case FsError::NotFound: return ENOENT;
	case FsError::ReadOnly: return EROFS;
	case FsError::InvalidPath: return EINVAL;
	case FsError::NotADir: return ENOTDIR;
	case FsError::NoSpace: return ENOSPC;
	case FsError::IoError: return EIO;
	case FsError::IsADir: return EISDIR;
	case FsError::NotEmpty: return ENOTEMPTY;
	case FsError::CrossDevice: return EXDEV;
	case FsError::Busy: return EBUSY;
	case FsError::NotSupported: return ENOTSUP;
	case FsError::InvalidArgument: return EINVAL;
	case FsError::Stale: return ESTALE;
	}
	return EIO;
}

constexpr Rights ALL_RIGHTS =
    RightsBits::Read | RightsBits::Write | RightsBits::Enumerate | RightsBits::Modify;

// Open the process's FS-slot FileSystem's root Dir once and cache its slot.
// Fails if the process wasn't `run`-spawned with a FileSystem capability at
// the well-known `etos::FS` slot.
bool ensureRootLocked() {
	if (rootDirSlot != etos::NO_SLOT)
		return true;
	// `etos::FS` is a borrowed, persistent per-process capability slot, not
	// something this call owns — release the temporary wrapper immediately
	// after the call so its destructor doesn't close it.
	Dir root(etos::NO_SLOT);
	FileSystem fs(etos::FS);
	auto err = fs.root(ALL_RIGHTS, &root);
	fs.release();
	if (!err.is_ok())
		return false;
	rootDirSlot = root.release();
	return true;
}

// Every generated wrapper owns (and on destruction closes) its slot; this one
// is the persistent root and must never be closed, so it is always borrowed
// through this and `.release()`d straight after the call.
struct RootBorrow {
	Dir dir{rootDirSlot};
	~RootBorrow() { dir.release(); }
};

// A path normalised to idl/fs.idl's rules: relative to the root, components
// separated by single `/`, no `.`/`..`/empty components (`""` is the root
// itself). POSIX `..` is resolved lexically — there are no symlinks on etos
// to make that wrong — and climbing above the root stays at the root, as it
// does on any Unix.
struct NormPath {
	char buf[4096];
	size_t len = 0;
	const uint8_t *data() const { return reinterpret_cast<const uint8_t *>(buf); }
};

// Hand-rolled rather than via strlen/memcpy: this file is linked into ld.so
// too (rtld_sources in sysdeps/etos/meson.build), which has no libc string
// implementation available to it.
int normalizePath(const char *in, NormPath *out) {
	out->len = 0;
	const char *p = in;
	while (*p) {
		while (*p == '/')
			p++;
		const char *start = p;
		while (*p && *p != '/')
			p++;
		size_t n = static_cast<size_t>(p - start);
		if (n == 0 || (n == 1 && start[0] == '.'))
			continue;
		if (n == 2 && start[0] == '.' && start[1] == '.') {
			while (out->len > 0 && out->buf[out->len - 1] != '/')
				out->len--;
			if (out->len > 0)
				out->len--; // the separator before the dropped component
			continue;
		}
		size_t need = out->len + (out->len ? 1 : 0) + n;
		if (need >= sizeof(out->buf))
			return ENAMETOOLONG;
		if (out->len)
			out->buf[out->len++] = '/';
		for (size_t i = 0; i < n; i++)
			out->buf[out->len++] = start[i];
	}
	out->buf[out->len] = '\0';
	return 0;
}

// Normalise `path` and make sure the root is open. Caller holds `fsLock`.
int preparePathLocked(const char *path, NormPath *out) {
	if (!ensureRootLocked())
		return ENOENT;
	if (*path == '\0')
		return ENOENT;
	return normalizePath(path, out);
}

void fillStat(const NodeInfo &info, struct stat *statbuf) {
	memset(statbuf, 0, sizeof(*statbuf));
	bool dir = info.kind == NodeKind::Dir;
	// No permission bits on etos — access is the capability's `Rights` — so
	// report the conventional defaults rather than anything that would make
	// a caller refuse to try.
	statbuf->st_mode = dir ? (S_IFDIR | 0755) : (S_IFREG | 0644);
	statbuf->st_size = dir ? 0 : static_cast<off_t>(info.size);
	// etos has no real inode numbers everywhere; a fixed non-zero value keeps
	// any caller that (wrongly, but commonly) treats 0 as "no file" working.
	statbuf->st_ino = info.node_id ? info.node_id : 1;
	statbuf->st_nlink = 1;
	statbuf->st_blksize = 4096;
	statbuf->st_blocks = (statbuf->st_size + 511) / 512;
	statbuf->st_mtim.tv_sec = static_cast<time_t>(info.modified / 1000000000);
	statbuf->st_mtim.tv_nsec = static_cast<long>(info.modified % 1000000000);
	statbuf->st_atim = statbuf->st_mtim;
	statbuf->st_ctim = statbuf->st_mtim;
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
	// other fd is a file opened via Sysdeps<Open>, written positionally at
	// its tracked offset (or at the end, for O_APPEND).
	if (fd != static_cast<int>(etos::STDOUT) && fd != etos::STDERR_FD) {
		fsLock.lock();
		OffsetEntry *entry = findEntryLocked(fd);
		if (!entry) {
			fsLock.unlock();
			return EBADF;
		}
		uint64_t offset = entry->offset;
		bool append = entry->append;
		bool writable = entry->writable;
		fsLock.unlock();
		if (!writable)
			return EBADF;

		File file(static_cast<uint32_t>(fd));
		uint64_t written = 0;
		uint64_t end = 0;
		auto err = append
		               // The server picks the offset under its own lock, so
		               // concurrent appenders can't land on the same one.
		               ? file.append(static_cast<const uint8_t *>(buf), size, &written, &end)
		               : file.write_at(offset, static_cast<const uint8_t *>(buf), size, &written);
		file.release(); // ownership of fd stays in offsetTable, not this temporary
		if (!err.is_ok())
			return fsErrno(err);
		if (!append)
			end = offset + written;

		fsLock.lock();
		entry = findEntryLocked(fd);
		if (entry)
			entry->offset = end;
		fsLock.unlock();
		*ret = static_cast<ssize_t>(written);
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
		bool readable = entry->readable;
		fsLock.unlock();
		if (!readable)
			return EBADF;

		File file(static_cast<uint32_t>(fd));
		size_t readLen = 0;
		auto err = file.read_at(offset, size, static_cast<uint8_t *>(buf), size, &readLen);
		file.release(); // ownership of fd stays in offsetTable, not this temporary
		if (!err.is_ok())
			return fsErrno(err);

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
		NodeInfo info{};
		auto err = file.stat(&info);
		file.release(); // ownership of fd stays in offsetTable, not this temporary
		if (!err.is_ok())
			return fsErrno(err);
		uint64_t fileSize = info.size;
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
// dirent.cpp) on top of idl/fs.idl's Dir.List() -> DirStream.Next().
// `readdir()` calls `ReadEntries` to refill its own internal buffer whenever
// it runs out of already-decoded entries; on the wire there is one
// DirStream.Next() RPC per entry, so this loops calling Next() until either
// the caller's buffer is full or the stream reports DirIterDone.
int Sysdeps<OpenDir>::operator()(const char *path, int *fd) {
	fsLock.lock();
	NormPath norm;
	if (int e = preparePathLocked(path, &norm); e) {
		fsLock.unlock();
		return e;
	}
	Dir dir(etos::NO_SLOT);
	DirStream stream(etos::NO_SLOT);
	{
		RootBorrow root;
		auto err = root.dir.open_dir(norm.data(), norm.len, RightsBits::Enumerate, 0, &dir);
		if (!err.is_ok()) {
			fsLock.unlock();
			return fsErrno(err);
		}
	}
	auto err = dir.list(&stream); // `dir` itself isn't needed once we have its stream
	if (!err.is_ok()) {
		fsLock.unlock();
		return fsErrno(err);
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
		NodeKind kind{};
		uint8_t nameBuf[__MLIBC_NAME_MAX + 1];
		size_t nameLen = 0;
		auto err = streamBorrow.next(&kind, nameBuf, sizeof(nameBuf), &nameLen);
		streamBorrow.release();
		if (!err.is_ok())
			break; // DirIterDone (the only declared error) -- end of directory

		if (nameLen > __MLIBC_NAME_MAX)
			nameLen = __MLIBC_NAME_MAX; // defensive: server should never send more
		auto *ent = reinterpret_cast<struct dirent *>(out + used);
		ent->d_ino = 1;
		// The real iteration cursor lives server-side in the DirStream, not
		// in a seek offset a client could round-trip back in -- there's
		// nothing meaningful to put here.
		ent->d_off = 0;
		ent->d_reclen = static_cast<reclen_t>(sizeof(struct dirent));
		ent->d_type = kind == NodeKind::Dir ? DT_DIR : DT_REG;
		memcpy(ent->d_name, nameBuf, nameLen);
		ent->d_name[nameLen] = '\0';
		used += sizeof(struct dirent);
	}
	*bytes_read = used;
	return 0;
}

// The returned fd *is* the freshly opened File's object slot (see the
// "filesystem: fd table + path resolution" section above). `mode` is
// ignored: etos has no permission bits, access is the capability's rights.
int Sysdeps<Open>::operator()(const char *pathname, int flags, mode_t mode, int *fd) {
	(void)mode;
	Rights rights = 0;
	switch (flags & O_ACCMODE) {
	case O_RDONLY: rights = RightsBits::Read; break;
	case O_WRONLY: rights = RightsBits::Write; break;
	case O_RDWR: rights = RightsBits::Read | RightsBits::Write; break;
	default: return EINVAL;
	}
	OpenFlags openFlags = 0;
	if (flags & O_CREAT)
		openFlags |= OpenFlagsBits::Create;
	if ((flags & O_CREAT) && (flags & O_EXCL))
		openFlags |= OpenFlagsBits::Exclusive;
	if ((flags & O_TRUNC) && (rights & RightsBits::Write))
		openFlags |= OpenFlagsBits::Truncate;

	fsLock.lock();
	NormPath norm;
	if (int e = preparePathLocked(pathname, &norm); e) {
		fsLock.unlock();
		return e;
	}
	File file(etos::NO_SLOT);
	{
		RootBorrow root;
		auto err = root.dir.open_file(norm.data(), norm.len, rights, openFlags, &file);
		if (!err.is_ok()) {
			fsLock.unlock();
			return fsErrno(err);
		}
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
		return EMFILE; // `file`'s destructor closes the slot
	}
	entry->used = true;
	entry->append = (flags & O_APPEND) != 0;
	entry->readable = (rights & RightsBits::Read) != 0;
	entry->writable = (rights & RightsBits::Write) != 0;
	entry->fd = file.release();
	entry->offset = 0;
	*fd = static_cast<int>(entry->fd);
	fsLock.unlock();
	return 0;
}

// Practically required for buffered stdio (fstat-based block-size probing)
// even though it isn't in mlibc's hard-mandatory sysdep list.
int Sysdeps<Stat>::operator()(fsfd_target fsfdt, int fd, const char *path, int flags, struct stat *statbuf) {
	(void)flags; // no symlinks, so AT_SYMLINK_NOFOLLOW changes nothing
	NodeInfo info{};
	if (fsfdt == fsfd_target::fd) {
		fsLock.lock();
		bool isDir = findDirEntryLocked(fd) != nullptr;
		fsLock.unlock();
		if (isDir) {
			info.kind = NodeKind::Dir;
		} else {
			File file(static_cast<uint32_t>(fd));
			auto err = file.stat(&info);
			file.release(); // the fd's slot stays open
			if (!err.is_ok())
				return err.kind == etos_idl::ErrKind::App ? fsErrno(err) : EBADF;
		}
	} else if (fsfdt == fsfd_target::path || (fsfdt == fsfd_target::fd_path && fd == AT_FDCWD)) {
		fsLock.lock();
		NormPath norm;
		if (int e = preparePathLocked(path, &norm); e) {
			fsLock.unlock();
			return e;
		}
		RootBorrow root;
		auto err = root.dir.stat(norm.data(), norm.len, &info);
		fsLock.unlock();
		if (!err.is_ok())
			return fsErrno(err);
	} else {
		return ENOSYS;
	}
	fillStat(info, statbuf);
	return 0;
}

// ── filesystem: namespace operations ─────────────────────────────────────────
//
// Each is one `Dir` RPC on the root with the whole normalised path — see
// idl/fs.idl. `*at()` variants accept only AT_FDCWD: etos has no cwd, and a
// directory fd here is a `DirStream`, not a `Dir` a path could be resolved
// against.

namespace {

int unlinkPath(const char *path, UnlinkFlags flags) {
	fsLock.lock();
	NormPath norm;
	if (int e = preparePathLocked(path, &norm); e) {
		fsLock.unlock();
		return e;
	}
	RootBorrow root;
	auto err = root.dir.unlink(norm.data(), norm.len, flags);
	fsLock.unlock();
	return err.is_ok() ? 0 : fsErrno(err);
}

int mkdirPath(const char *path) {
	fsLock.lock();
	NormPath norm;
	if (int e = preparePathLocked(path, &norm); e) {
		fsLock.unlock();
		return e;
	}
	RootBorrow root;
	Dir created(etos::NO_SLOT);
	auto err = root.dir.open_dir(
	    norm.data(), norm.len, 0, OpenFlagsBits::Create | OpenFlagsBits::Exclusive, &created
	);
	fsLock.unlock();
	return err.is_ok() ? 0 : fsErrno(err);
}

int renamePath(const char *from, const char *to) {
	fsLock.lock();
	NormPath normFrom, normTo;
	if (int e = preparePathLocked(from, &normFrom); e) {
		fsLock.unlock();
		return e;
	}
	if (int e = preparePathLocked(to, &normTo); e) {
		fsLock.unlock();
		return e;
	}
	PathPair pair{{normFrom.data(), normFrom.len}, {normTo.data(), normTo.len}};
	RootBorrow root;
	auto err = root.dir.rename(pair, root.dir, 0);
	fsLock.unlock();
	return err.is_ok() ? 0 : fsErrno(err);
}

} // namespace

int Sysdeps<Unlinkat>::operator()(int dirfd, const char *path, int flags) {
	if (dirfd != AT_FDCWD)
		return ENOTSUP;
	return unlinkPath(path, (flags & AT_REMOVEDIR) ? UnlinkFlagsBits::RemoveDir : 0);
}

int Sysdeps<Rmdir>::operator()(const char *path) {
	return unlinkPath(path, UnlinkFlagsBits::RemoveDir);
}

int Sysdeps<Mkdir>::operator()(const char *path, mode_t mode) {
	(void)mode;
	return mkdirPath(path);
}

int Sysdeps<Mkdirat>::operator()(int dirfd, const char *path, mode_t mode) {
	(void)mode;
	if (dirfd != AT_FDCWD)
		return ENOTSUP;
	return mkdirPath(path);
}

int Sysdeps<Rename>::operator()(const char *path, const char *new_path) {
	return renamePath(path, new_path);
}

int Sysdeps<Renameat>::operator()(int olddirfd, const char *old_path, int newdirfd, const char *new_path) {
	if (olddirfd != AT_FDCWD || newdirfd != AT_FDCWD)
		return ENOTSUP;
	return renamePath(old_path, new_path);
}

int Sysdeps<Ftruncate>::operator()(int fd, size_t size) {
	fsLock.lock();
	OffsetEntry *entry = findEntryLocked(fd);
	bool writable = entry && entry->writable;
	fsLock.unlock();
	if (!writable)
		return EBADF; // not an open file, or not open for writing
	File file(static_cast<uint32_t>(fd));
	auto err = file.truncate(size);
	file.release();
	return err.is_ok() ? 0 : fsErrno(err);
}

int Sysdeps<Fsync>::operator()(int fd) {
	fsLock.lock();
	bool isFile = findEntryLocked(fd) != nullptr;
	fsLock.unlock();
	if (!isFile)
		return EINVAL;
	File file(static_cast<uint32_t>(fd));
	auto err = file.sync();
	file.release();
	return err.is_ok() ? 0 : fsErrno(err);
}

// Only the anonymous case is implemented — file-backed mappings are not (a
// `File` is an RPC object with no pages to map). This exists because mlibc's own internal allocator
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


// ── positional I/O, cwd, access, rlimit ──────────────────────────────────────

// Like Read/Write but at a caller-supplied offset, leaving the fd's own offset
// untouched (File's RPCs are offset-explicit anyway). Needed by LLVM/clang.
int Sysdeps<Pread>::operator()(int fd, void *buf, size_t n, off_t off, ssize_t *bytes_read) {
	if (off < 0)
		return EINVAL;
	fsLock.lock();
	OffsetEntry *entry = findEntryLocked(fd);
	bool readable = entry && entry->readable;
	fsLock.unlock();
	if (!entry)
		return EBADF;
	if (!readable)
		return EBADF;
	File file(static_cast<uint32_t>(fd));
	size_t got = 0;
	auto err = file.read_at(static_cast<uint64_t>(off), n, static_cast<uint8_t *>(buf), n, &got);
	file.release(); // ownership of fd stays in offsetTable
	if (!err.is_ok())
		return fsErrno(err);
	*bytes_read = static_cast<ssize_t>(got);
	return 0;
}

int Sysdeps<Pwrite>::operator()(int fd, const void *buf, size_t n, off_t off, ssize_t *bytes_written) {
	if (off < 0)
		return EINVAL;
	fsLock.lock();
	OffsetEntry *entry = findEntryLocked(fd);
	bool writable = entry && entry->writable;
	fsLock.unlock();
	if (!entry || !writable)
		return EBADF;
	File file(static_cast<uint32_t>(fd));
	// One request per chunk: a request carries its data, and the server's
	// receive buffer is finite (idl/fs.idl), so a big write is bounded calls.
	constexpr size_t CHUNK = 64 * 1024;
	auto src = static_cast<const uint8_t *>(buf);
	size_t done = 0;
	int result = 0;
	while (result == 0 && done < n) {
		size_t len = n - done < CHUNK ? n - done : CHUNK;
		uint64_t wrote = 0;
		auto err = file.write_at(static_cast<uint64_t>(off) + done, src + done, len, &wrote);
		if (!err.is_ok()) {
			result = fsErrno(err);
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
	*bytes_written = static_cast<ssize_t>(done); // a partial write reports what landed
	return 0;
}

// etos has no per-process working directory: every path is relative to the FS
// root (see `normalizePath`), so "the cwd" is always "/". LLVM's
// `sys::fs::current_path`/`make_absolute` (clang) call getcwd unconditionally.
int Sysdeps<GetCwd>::operator()(char *buffer, size_t size) {
	if (size < 2)
		return ERANGE;
	buffer[0] = '/';
	buffer[1] = '\0';
	return 0;
}

// Existence check only (there is no permission model — access is the
// capability's `Rights`): a path is accessible if it names anything. `mode` is
// ignored, so W_OK/X_OK are not checked (W_OK succeeds under read-only /initfs).
int Sysdeps<Access>::operator()(const char *path, int mode) {
	(void)mode;
	fsLock.lock();
	NormPath norm;
	if (int e = preparePathLocked(path, &norm); e) {
		fsLock.unlock();
		return e;
	}
	RootBorrow root;
	NodeInfo info{};
	auto err = root.dir.stat(norm.data(), norm.len, &info);
	fsLock.unlock();
	return err.is_ok() ? 0 : fsErrno(err);
}

// No resource limits exist on etos. The one answer that matters is the stack:
// clang's `ensureSufficientStack` reads RLIMIT_STACK to decide how deep it may
// recurse, and `run` gives a large-stack program 16 MiB (LARGE_STACK_SIZE_PAGES);
// everything else is unlimited.
int Sysdeps<GetRlimit>::operator()(int resource, struct rlimit *limit) {
	if (resource == RLIMIT_STACK) {
		// The conservative figure: every process has at least 2 MiB, but only
		// some `run`-spawned programs get more, and over-reporting makes callers
		// like clang recurse deeper than the real stack allows.
		limit->rlim_cur = 2ull * 1024 * 1024;
		limit->rlim_max = 2ull * 1024 * 1024;
	} else {
		limit->rlim_cur = RLIM_INFINITY;
		limit->rlim_max = RLIM_INFINITY;
	}
	return 0;
}

} // namespace mlibc
