#pragma once

#include <mlibc/sysdep-signatures.hpp>

namespace mlibc {

struct EtosSysdepTags :
	LibcPanic,
	LibcLog,
	Isatty,
	Write,
	TcbSet,
	AnonAllocate,
	AnonFree,
	Seek,
	Exit,
	Close,
	FutexWake,
	FutexWait,
	Read,
	Open,
	Stat,
	VmMap,
	VmUnmap,
	VmProtect,
	ClockGet,
	Sleep,
	Clone,
	PrepareStack,
	ThreadExit,
	GetPid,
	GetUid,
	GetEuid,
	GetGid,
	GetEgid,
	Kill,
	OpenDir,
	ReadEntries,
	Unlinkat,
	Rmdir,
	Mkdir,
	Mkdirat,
	Rename,
	Renameat,
	Ftruncate,
	Fsync,
	Uname,
	GetEntropy,
	PosixSpawn,
	Waitpid,
	Pread,
	Pwrite,
	GetCwd,
	Access,
	GetRlimit
{};

template<typename Tag>
using Sysdeps = SysdepOf<EtosSysdepTags, Tag>;

struct SysdepTraits {
	static constexpr bool usesRtNetlink = false;
};

} // namespace mlibc
