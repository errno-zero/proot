/* -*- c-set-style: "K&R"; c-basic-offset: 8 -*-
 *
 * This file is part of PRoot.
 *
 * Copyright (C) 2015 STMicroelectronics
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License as
 * published by the Free Software Foundation; either version 2 of the
 * License, or (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301 USA.
 */

#include <assert.h>      /* assert(3), */
#include <stdint.h>      /* intptr_t, */
#include <errno.h>       /* E*, */
#include <stdio.h>       /* FILE, fopen(3), fgets(3), sscanf(3), fclose(3), */
#include <fcntl.h>       /* O_PATH, */
#include <sys/queue.h>   /* LIST_*, */
#include <sys/stat.h>    /* chmod(2), stat(2) */
#include <sys/types.h>   /* uid_t, gid_t, get*id(2), */
#include <unistd.h>      /* get*id(2),  */
#include <sys/ptrace.h>  /* linux.git:c0a3a20b  */
#include <sys/prctl.h>   /* PR_SET_KEEPCAPS, PR_GET_KEEPCAPS, */
#include <linux/audit.h> /* AUDIT_ARCH_*,  */
#include <string.h>      /* memcpy(3), */
#include <stdlib.h>      /* strtol(3), */
#include <linux/auxvec.h>/* AT_,  */
#include <sys/socket.h>  /* cmsghdr, */
#include <linux/net.h>   /* SYS_SOCKET, SYS_GETSOCKOPT, */

#include "extension/extension.h"
#include "syscall/syscall.h"
#include "syscall/sysnum.h"
#include "syscall/seccomp.h"
#include "syscall/chain.h"
#include "execve/execve.h"
#include "tracee/tracee.h"
#include "tracee/abi.h"
#include "tracee/mem.h"
#include "execve/auxv.h"
#include "path/binding.h"
#include "arch.h"

#include "extension/fake_id0/chown.h"
#include "extension/fake_id0/getsockopt.h"
#include "extension/fake_id0/sendmsg.h"
#include "extension/fake_id0/socket.h"
#include "extension/fake_id0/stat.h"
#ifdef USERLAND
#include "extension/fake_id0/open.h"
#include "extension/fake_id0/unlink.h"
#include "extension/fake_id0/rename.h"
#include "extension/fake_id0/chmod.h"
#include "extension/fake_id0/utimensat.h"
#include "extension/fake_id0/access.h"
#include "extension/fake_id0/exec.h"
#include "extension/fake_id0/link.h"
#include "extension/fake_id0/symlink.h"
#include "extension/fake_id0/mk.h"
#include "extension/fake_id0/stat.h"
#include "extension/fake_id0/helper_functions.h"
#endif

/**
 * Return true if @sysnum is the legacy getresuid/getresgid of a 32-bit
 * ABI, which reports 16-bit IDs; getres[ug]id32 and the syscalls of
 * 64-bit ABIs report 32-bit IDs.
 */
static bool is_16bit_id_syscall(const Tracee *tracee, Sysnum sysnum)
{
	if (sysnum != PR_getresuid && sysnum != PR_getresgid)
		return false;
#if defined(ARCH_X86_64) || defined(ARCH_ARM64)
	return get_abi(tracee) == ABI_2;
#else
	(void) tracee;
	return true;
#endif
}

/**
 * Copy config->@field to the tracee's memory location pointed to by
 * @sysarg, 16 or 32 bits wide according to @sysnum.  Android apps
 * outside the owner user have IDs above 65535, so a 16-bit write
 * would leave their high bits in the tracee's 32-bit uid_t.
 */
#define POKE_MEM_ID(sysnum, sysarg, field) do {				\
	word_t address = peek_reg(tracee, ORIGINAL, sysarg);		\
	if (is_16bit_id_syscall(tracee, sysnum))			\
		poke_uint16(tracee, address, config->field);		\
	else								\
		poke_uint32(tracee, address, config->field);		\
	if (errno != 0)							\
		return -errno;						\
} while (0)

/**
 * Clear the fake CAP_SETUID/CAP_SETGID flag (caps_active) when a setuid-
 * family syscall has just performed a "permanent" privilege drop: at
 * least one of r/e/s uid was 0 before the call and none is 0 after.
 * This mirrors the Linux rule that clears capabilities on such a
 * transition, unless prctl(PR_SET_KEEPCAPS, 1) was used.  Operates on
 * the current Config in scope.
 */
#define MAYBE_DROP_CAPS(prev_root) do {					\
	if ((prev_root) && !config->keep_caps				\
	    && config->ruid != 0 && config->euid != 0			\
	    && config->suid != 0)					\
		config->caps_active = false;				\
} while (0)

/**
 * Emulate setuid(2) and setgid(2).
 */
#define SETXID(id, version) do {					\
	id ## _t id = peek_reg(tracee, version, SYSARG_1);		\
	bool prev_root = (config->ruid == 0 || config->euid == 0	\
			  || config->suid == 0);			\
	bool allowed;							\
									\
	/* "EPERM: The user is not privileged (does not have the	\
	 * CAP_SETUID capability) and uid does not match the real UID	\
	 * or saved set-user-ID of the calling process." -- man		\
	 * setuid */							\
	allowed = (config->euid == 0 || config->caps_active		\
		|| id == config->r ## id				\
		|| id == config->e ## id				\
		|| id == config->s ## id);				\
	if (!allowed)							\
		return -EPERM;						\
									\
	/* "If the effective UID of the caller is root [or it holds	\
	 * CAP_SETUID], the real UID and saved set-user-ID are also	\
	 * set." -- man setuid */					\
	if (config->euid == 0 || config->caps_active) {			\
		config->r ## id = id;					\
		config->s ## id = id;					\
	}								\
									\
	/* "whenever the effective user ID is changed, fsuid will also	\
	 * be changed to the new value of the effective user ID."  --	\
	 * man setfsuid */						\
	config->e ## id  = id;						\
	config->fs ## id = id;						\
									\
	MAYBE_DROP_CAPS(prev_root);					\
									\
	poke_reg(tracee, SYSARG_RESULT, 0);				\
	return 0;							\
} while (0)

/**
 * Check whether @id is set or not.
 */
#define UNSET_ID(id) (id == (uid_t) -1)

/**
 * Check whether @id is change or not.
 */
#define UNCHANGED_ID(id) (UNSET_ID(id) || id == config->id)

/**
 * Emulate setreuid(2) and setregid(2).
 */
#define SETREXID(id, version) do {					\
	id ## _t r ## id = peek_reg(tracee, version, SYSARG_1); 	\
	id ## _t e ## id = peek_reg(tracee, version, SYSARG_2); 	\
	bool prev_root = (config->ruid == 0 || config->euid == 0	\
			  || config->suid == 0);			\
	bool allowed;							\
									\
	/* "Unprivileged processes may only set the effective user ID	\
	 * to the real user ID, the effective user ID, or the saved	\
	 * set-user-ID.							\
	 *								\
	 * Unprivileged users may only set the real user ID to the	\
	 * real user ID or the effective user ID."			\
	 *
	 * "EPERM: The calling process is not privileged (does not	\
	 * have the CAP_SETUID) and a change other than:		\
	 * 1. swapping the effective user ID with the real user ID,	\
	 *    or;							\
	 * 2. setting one to the value of the other, or ;		\
	 * 3. setting the effective user ID to the value of the saved	\
	 *    set-user-ID						\
	 * was specified." -- man setreuid				\
	 *								\
	 * Is it possible to "ruid <- euid" and "euid <- suid" at the	\
	 * same time?  */						\
	allowed = (config->euid == 0 || config->caps_active		\
		|| (UNCHANGED_ID(e ## id) && UNCHANGED_ID(r ## id))	\
		|| (r ## id == config->e ## id && (e ## id == config->r ## id || UNCHANGED_ID(e ## id))) \
		|| (e ## id == config->r ## id && (r ## id == config->e ## id || UNCHANGED_ID(r ## id))) \
		|| (e ## id == config->s ## id && UNCHANGED_ID(r ## id))); \
	if (!allowed)							\
		return -EPERM;						\
									\
	/* "Supplying a value of -1 for either the real or effective	\
	 * user ID forces the system to leave that ID unchanged.	\
	 * [...]  If the real user ID is set or the effective user ID	\
	 * is set to a value not equal to the previous real user ID,	\
	 * the saved set-user-ID will be set to the new effective user	\
	 * ID." -- man setreuid */					\
	if (!UNSET_ID(e ## id)) {					\
		if (e ## id != config->r ## id)				\
			config->s ## id = e ## id;			\
									\
		config->e ## id  = e ## id;				\
		config->fs ## id = e ## id;				\
	}								\
									\
	/* Since it changes the current ruid value, this has to be	\
	 * done after euid handling. */					\
	if (!UNSET_ID(r ## id)) {					\
		if (!UNSET_ID(e ## id))					\
			config->s ## id = e ## id;			\
		config->r ## id = r ## id;				\
	}								\
									\
	MAYBE_DROP_CAPS(prev_root);					\
									\
	poke_reg(tracee, SYSARG_RESULT, 0);				\
	return 0;							\
} while (0)

/**
 * Check if @var is equal to any config->r{@type}id's.
 */
#define EQUALS_ANY_ID(var, type)  (var == config->r ## type ## id \
				|| var == config->e ## type ## id \
				|| var == config->s ## type ## id)

/**
 * Emulate setresuid(2) and setresgid(2).
 */
#define SETRESXID(type,version) do {						\
	type ## id_t r ## type ## id = peek_reg(tracee, version, SYSARG_1);	\
	type ## id_t e ## type ## id = peek_reg(tracee, version, SYSARG_2);	\
	type ## id_t s ## type ## id = peek_reg(tracee, version, SYSARG_3);	\
	bool prev_root = (config->ruid == 0 || config->euid == 0	\
			  || config->suid == 0);			\
	bool allowed;							\
									\
	/* "Unprivileged user processes may change the real UID,	\
	 * effective UID, and saved set-user-ID, each to one of: the	\
	 * current real UID, the current effective UID or the current	\
	 * saved set-user-ID.						\
	 *								\
	 * Privileged processes (on Linux, those having the CAP_SETUID	\
	 * capability) may set the real UID, effective UID, and saved	\
	 * set-user-ID to arbitrary values." -- man setresuid */	\
	allowed = (config->euid == 0 || config->caps_active		\
		|| ((UNSET_ID(r ## type ## id) || EQUALS_ANY_ID(r ## type ## id, type)) \
		 && (UNSET_ID(e ## type ## id) || EQUALS_ANY_ID(e ## type ## id, type)) \
		 && (UNSET_ID(s ## type ## id) || EQUALS_ANY_ID(s ## type ## id, type)))); \
	if (!allowed)							\
		return -EPERM;						\
									\
	/* "If one of the arguments equals -1, the corresponding value	\
	 * is not changed." -- man setresuid */				\
	if (!UNSET_ID(r ## type ## id))					\
		config->r ## type ## id = r ## type ## id;		\
									\
	if (!UNSET_ID(e ## type ## id)) {				\
		/* "the file system UID is always set to the same	\
		 * value as the (possibly new) effective UID." -- man	\
		 * setresuid */						\
		config->e ## type ## id  = e ## type ## id;		\
		config->fs ## type ## id = e ## type ## id;		\
	}								\
									\
	if (!UNSET_ID(s ## type ## id))					\
		config->s ## type ## id = s ## type ## id;		\
									\
	MAYBE_DROP_CAPS(prev_root);					\
									\
	poke_reg(tracee, SYSARG_RESULT, 0);				\
	return 0;							\
} while (0)

/**
 * Emulate setfsuid(2) and setfsgid(2).
 */
#define SETFSXID(type) do {						\
	uid_t fs ## type ## id = peek_reg(tracee, ORIGINAL, SYSARG_1); 	\
	uid_t old_fs ## type ## id = config->fs ## type ## id;		\
	bool allowed;							\
									\
	/* "setfsuid() will succeed only if the caller is the		\
	 * superuser or if fsuid matches either the real user ID,	\
	 * effective user ID, saved set-user-ID, or the current value	\
	 * of fsuid." -- man setfsuid */				\
	allowed = (config->euid == 0 || config->caps_active		\
		|| fs ## type ## id == config->fs ## type ## id		\
		|| EQUALS_ANY_ID(fs ## type ## id, type));		\
	if (allowed)							\
		config->fs ## type ## id = fs ## type ## id;		\
									\
	/* "On success, the previous value of fsuid is returned.  On	\
	 * error, the current value of fsuid is returned." -- man	\
	 * setfsuid */							\
	poke_reg(tracee, SYSARG_RESULT, old_fs ## type ## id);		\
	return 0;							\
} while (0)

/* A file whose permissions are relaxed, or about to be changed by
 * chmod(2), for the duration of the syscalls that use it.  There's only
 * one per file, whatever the number of tracees: its permissions are the
 * same for all of them.  */
typedef struct shared_file {
	/* Opened with O_PATH, hence the inode can't be reused.  */
	int fd;
	dev_t device;
	ino_t inode;

	/* The mode this file is supposed to have, and the permissions it
	 * was granted in addition.  */
	mode_t mode;
	mode_t granted;

	/* Number of chmod(2) that were made on this file.  */
	size_t nb_chmods;

	/* Number of ModifiedNode that refer to this file.  */
	size_t nb_users;

	LIST_ENTRY(shared_file) link;
} SharedFile;

static LIST_HEAD(shared_files, shared_file) shared_files = LIST_HEAD_INITIALIZER(shared_files);

/* A file the current syscall of a tracee uses.  */
typedef struct modified_node {
	SharedFile *file;

	/* If this syscall is the chmod(2) number @chmod of this file, the
	 * mode it was supposed to have before.  */
	size_t chmod;
	mode_t former_mode;

	struct modified_node *next;
} ModifiedNode;

/* List of syscalls handled by this extensions.  */
static FilteredSysnum filtered_sysnums[] = {
#ifdef USERLAND
	{ PR_access,		FILTER_SYSEXIT },
	{ PR_creat,		FILTER_SYSEXIT },
	{ PR_faccessat,		FILTER_SYSEXIT },
	{ PR_faccessat2,	FILTER_SYSEXIT },
	{ PR_link,		FILTER_SYSEXIT },
	{ PR_linkat,		FILTER_SYSEXIT },
	{ PR_mkdir,		FILTER_SYSEXIT },
	{ PR_mkdirat,		FILTER_SYSEXIT },
	{ PR_rename,		FILTER_SYSEXIT },
	{ PR_renameat,		FILTER_SYSEXIT },
	{ PR_renameat2,		FILTER_SYSEXIT },
	{ PR_symlink,		FILTER_SYSEXIT },
	{ PR_symlinkat,		FILTER_SYSEXIT },
	{ PR_umask,		FILTER_SYSEXIT },
	{ PR_unlink,		FILTER_SYSEXIT },
	{ PR_unlinkat,		FILTER_SYSEXIT },
	{ PR_utimensat,		FILTER_SYSEXIT },
#endif
	{ PR_capset,		FILTER_SYSEXIT },
	{ PR_chmod,		FILTER_SYSEXIT },
	{ PR_chown,		FILTER_SYSEXIT },
	{ PR_chown32,		FILTER_SYSEXIT },
	{ PR_chroot,		FILTER_SYSEXIT },
	{ PR_execve,		FILTER_SYSEXIT },
	{ PR_fchmod,		FILTER_SYSEXIT },
	{ PR_fchmodat,		FILTER_SYSEXIT },
	{ PR_fchmodat2,		FILTER_SYSEXIT },
	{ PR_fchown,		FILTER_SYSEXIT },
	{ PR_fchown32,		FILTER_SYSEXIT },
	{ PR_fchownat,		FILTER_SYSEXIT },
	{ PR_fstat,		FILTER_SYSEXIT },
	{ PR_fstat64,		FILTER_SYSEXIT },
	{ PR_fstatat64,		FILTER_SYSEXIT },
	{ PR_getegid,		0 },
	{ PR_getegid32,		0 },
	{ PR_geteuid,		0 },
	{ PR_geteuid32,		0 },
	{ PR_getgid,		0 },
	{ PR_getgid32,		0 },
	{ PR_getgroups,		FILTER_SYSEXIT },
	{ PR_getgroups32,	FILTER_SYSEXIT },
	{ PR_getresgid,		FILTER_SYSEXIT },
	{ PR_getresgid32,	FILTER_SYSEXIT },
	{ PR_getresuid,		FILTER_SYSEXIT },
	{ PR_getresuid32,	FILTER_SYSEXIT },
	{ PR_getuid,		0 },
	{ PR_getuid32,		0 },
	{ PR_getsockopt,	0 },
	{ PR_lchown,		FILTER_SYSEXIT },
	{ PR_lchown32,		FILTER_SYSEXIT },
	{ PR_lstat,		FILTER_SYSEXIT },
	{ PR_lstat64,		FILTER_SYSEXIT },
	{ PR_mknod,		FILTER_SYSEXIT },
	{ PR_mknodat,		FILTER_SYSEXIT },
	{ PR_newfstatat,	FILTER_SYSEXIT },
	{ PR_oldlstat,		FILTER_SYSEXIT },
	{ PR_oldstat,		FILTER_SYSEXIT },
	{ PR_prctl,		FILTER_BY_ARGS },
	{ PR_sendmsg,		0 },
	{ PR_setfsgid,		FILTER_SYSEXIT },
	{ PR_setfsgid32,	FILTER_SYSEXIT },
	{ PR_setfsuid,		FILTER_SYSEXIT },
	{ PR_setfsuid32,	FILTER_SYSEXIT },
	{ PR_setgid,		FILTER_SYSEXIT },
	{ PR_setgid32,		FILTER_SYSEXIT },
	{ PR_setgroups,		FILTER_SYSEXIT },
	{ PR_setgroups32,	FILTER_SYSEXIT },
	{ PR_setregid,		FILTER_SYSEXIT },
	{ PR_setregid32,	FILTER_SYSEXIT },
	{ PR_setreuid,		FILTER_SYSEXIT },
	{ PR_setreuid32,	FILTER_SYSEXIT },
	{ PR_setresgid,		FILTER_SYSEXIT },
	{ PR_setresgid32,	FILTER_SYSEXIT },
	{ PR_setresuid,		FILTER_SYSEXIT },
	{ PR_setresuid32,	FILTER_SYSEXIT },
	{ PR_setuid,		FILTER_SYSEXIT },
	{ PR_setuid32,		FILTER_SYSEXIT },
	{ PR_setxattr,		FILTER_SYSEXIT },
	{ PR_setdomainname,	FILTER_SYSEXIT },
	{ PR_sethostname,	FILTER_SYSEXIT },
	{ PR_socket,		0 },
	{ PR_socketcall,	0 },
	{ PR_lsetxattr,		FILTER_SYSEXIT },
	{ PR_fsetxattr,		FILTER_SYSEXIT },
	{ PR_stat,		FILTER_SYSEXIT },
	{ PR_stat64,		FILTER_SYSEXIT },
	{ PR_statfs,		FILTER_SYSEXIT },
	{ PR_statfs64,		FILTER_SYSEXIT },
	FILTERED_SYSNUM_END,
};

/**
 * Change the mode of @file to @mode.  The path it was found at can't be
 * used: once the syscall is done, it may lead nowhere, or to another
 * file, rename(2) does both.
 */
static int change_mode(const SharedFile *file, mode_t mode)
{
	char path[64];

	/* fchmod(2) refuses the descriptors opened with O_PATH.  */
	snprintf(path, sizeof(path), "/proc/self/fd/%d", file->fd);
	return chmod(path, mode & 07777);
}

/**
 * Return the shared file @statl is about, or NULL.
 */
static SharedFile *find_shared_file(const struct stat *statl)
{
	SharedFile *file;

	LIST_FOREACH(file, &shared_files, link) {
		if (file->device == statl->st_dev && file->inode == statl->st_ino)
			return file;
	}

	return NULL;
}

/**
 * Stop using @node->file.  Only its last user restores its mode, the
 * syscalls of the other ones would fail otherwise.
 *
 * Note: this is a Talloc destructor.
 */
static int release_file(ModifiedNode *node)
{
	SharedFile *file = node->file;

	if (--file->nb_users > 0)
		return 0;

	if (file->granted != 0)
		(void) change_mode(file, file->mode);

	LIST_REMOVE(file, link);
	(void) close(file->fd);
	TALLOC_FREE(file);
	return 0;
}

/**
 * Use the file @path leads to until the current syscall of the tracee
 * @config belongs to is done.  This function returns NULL if an error
 * occured, otherwise this file, and its status in @statl.
 */
static SharedFile *use_file(Config *config, const char *path, int flags, struct stat *statl)
{
	ModifiedNode *node;
	SharedFile *file;
	int fd;

	/* Look at the status of the very file that was opened, @path may
	 * lead to another one at any time.  */
	fd = open(path, O_PATH | O_CLOEXEC | flags);
	if (fd < 0)
		return NULL;

	/* Not in tracee->ctx, it doesn't always last until the syscall is
	 * executed: some kernels report one more stop before, and so does
	 * PRoot to the ptracer of the tracee.  */
	node = talloc_zero(config, ModifiedNode);
	if (node == NULL)
		goto error;

	/* fstat(2) refuses the descriptors opened with O_PATH before
	 * Linux 3.6.  */
	if (fstatat(fd, "", statl, AT_EMPTY_PATH) < 0)
		goto error;

	file = find_shared_file(statl);
	if (file != NULL)
		(void) close(fd);
	else {
		file = talloc_zero(NULL, SharedFile);
		if (file == NULL)
			goto error;

		file->fd = fd;
		file->device = statl->st_dev;
		file->inode = statl->st_ino;
		file->mode = statl->st_mode;
		LIST_INSERT_HEAD(&shared_files, file, link);
	}

	file->nb_users++;
	node->file = file;
	talloc_set_destructor(node, release_file);

	node->next = config->modified_nodes;
	config->modified_nodes = node;

	return file;

error:
	TALLOC_FREE(node);
	(void) close(fd);
	return NULL;
}

/**
 * Stop using the file use_file() has returned the last.
 */
static void release_last_file(Config *config)
{
	ModifiedNode *node = config->modified_nodes;

	config->modified_nodes = node->next;
	TALLOC_FREE(node);
}

/**
 * Restore the permissions override_permissions() has relaxed.
 */
static void restore_modes(Config *config)
{
	while (config->modified_nodes != NULL)
		release_last_file(config);
}

/**
 * Share the file the chmod(2) @tracee is about to make is for with the
 * other tracees, and with its own path: this one may lead through the
 * target itself, "." and "dir/." do for instance.  From now on, the mode
 * to restore is the one it asks for, and the permissions that are granted
 * right now remain until the syscalls that need them are done.  If it
 * fails, forget_failed_chmod() goes back to the former mode.
 */
static void share_chmod_target(Tracee *tracee, Config *config)
{
	char path[PATH_MAX];
	SharedFile *file;
	struct stat statl;
	bool is_descriptor = false;
	Reg mode_sysarg;
	int flags = 0;
	int status = 0;

	switch (get_sysnum(tracee, CURRENT)) {
	case PR_chmod:
		status = get_sysarg_path(tracee, path, SYSARG_1);
		mode_sysarg = SYSARG_2;
		break;

	case PR_fchmod:
		is_descriptor = true;
		mode_sysarg = SYSARG_2;
		break;

	case PR_fchmodat2:
		flags = peek_reg(tracee, CURRENT, SYSARG_4);
		/* Fall through.  */
	case PR_fchmodat:
		status = get_sysarg_path(tracee, path, SYSARG_2);
		is_descriptor = (status >= 0 && path[0] == '\0' && (flags & AT_EMPTY_PATH) != 0);
		mode_sysarg = SYSARG_3;
		break;

	default:
		return;
	}

	if (is_descriptor)
		snprintf(path, sizeof(path), "/proc/%d/fd/%d", tracee->pid,
			(int) peek_reg(tracee, CURRENT, SYSARG_1));
	else if (status < 0 || path[0] == '\0')
		return;

	/* The mode of a symlink can't be changed: with
	 * AT_SYMLINK_NOFOLLOW the syscall fails with EOPNOTSUPP and
	 * leaves everything as is, its target included.  */
	file = use_file(config, path, !is_descriptor && (flags & AT_SYMLINK_NOFOLLOW) != 0
				? O_NOFOLLOW : 0, &statl);
	if (file == NULL)
		return;

	config->modified_nodes->chmod = ++file->nb_chmods;
	config->modified_nodes->former_mode = file->mode;

	file->mode = peek_reg(tracee, CURRENT, mode_sysarg);
	if ((file->granted & ~file->mode) != 0)
		poke_reg(tracee, mode_sysarg, file->mode | file->granted);
}

/**
 * Forget the mode share_chmod_target() has recorded, if the chmod(2)
 * @tracee has just made failed.
 */
static void forget_failed_chmod(const Tracee *tracee, const Config *config)
{
	const ModifiedNode *node = config->modified_nodes;

	/* Another chmod(2) of this file may have started meanwhile, its
	 * mode is the one that counts.  */
	if (node == NULL || node->chmod == 0 || node->chmod != node->file->nb_chmods)
		return;

	/* The result isn't an error code if an outer seccomp policy has
	 * blocked the syscall, see is_statx_canceled().  */
	if (   tracee->status < 0
	    || tracee->sysexit_from_sigsys
	    || (int) peek_reg(tracee, CURRENT, SYSARG_RESULT) != 0)
		node->file->mode = node->former_mode;
}

/**
 * Tell whether the current syscall of @tracee needs no write permission
 * on the files and directories it names.
 */
static bool is_reading(const Tracee *tracee)
{
	const word_t writing = O_ACCMODE | O_CREAT | O_TRUNC;

	switch (get_sysnum(tracee, ORIGINAL)) {
	case PR_open:
		return (peek_reg(tracee, ORIGINAL, SYSARG_2) & writing) == O_RDONLY;

	case PR_openat:
		return (peek_reg(tracee, ORIGINAL, SYSARG_3) & writing) == O_RDONLY;

	case PR_access:
		return (peek_reg(tracee, ORIGINAL, SYSARG_2) & W_OK) == 0;

	case PR_faccessat:
	case PR_faccessat2:
		return (peek_reg(tracee, ORIGINAL, SYSARG_3) & W_OK) == 0;

	/* Being the owner is enough to change the mode.  */
	case PR_chmod:
	case PR_fchmodat:
	case PR_fchmodat2:
	case PR_chdir:
	case PR_chroot:
	case PR_execve:
	case PR_execveat:
	case PR_fchdir:
	case PR_fstatat64:
	case PR_getcwd:
	case PR_getxattr:
	case PR_inotify_add_watch:
	case PR_lgetxattr:
	case PR_listxattr:
	case PR_llistxattr:
	case PR_lstat:
	case PR_lstat64:
	case PR_name_to_handle_at:
	case PR_newfstatat:
	case PR_oldlstat:
	case PR_oldstat:
	case PR_open_tree:
	case PR_readlink:
	case PR_readlinkat:
	case PR_stat:
	case PR_stat64:
	case PR_statfs:
	case PR_statfs64:
	case PR_statx:
		return true;

	default:
		return false;
	}
}

/**
 * Grant @tracee the permissions its current syscall needs on @path, in
 * order to simulate CAP_DAC_OVERRIDE.  The original permissions are
 * restored by restore_modes() once this syscall is done.  See
 * HostPathAccess for the meaning of @access.
 */
static void override_permissions(Tracee *tracee, Config *config, const char *path,
				const HostPathAccess *access)
{
	bool is_final = access->is_final;
	const SharedFile *shared_file;
	SharedFile *file;
	struct stat perms;
	mode_t needed;
	mode_t mode;
	int status;

	/* Get the meta-data: stat(2) can't succeed where lstat(2)
	 * failed -- or was skipped because of the f2fs bug -- and it
	 * reports the same as lstat(2) for anything but a symlink.  */
	if (access->lstat == NULL)
		return;

	if (S_ISLNK(access->lstat->st_mode)) {
		status = stat(path, &perms);
		if (status < 0)
			return;
	}
	else
		perms = *access->lstat;

	/* Everything has to be readable, but writable only if the syscall
	 * may need it: the other processes see each change.  */
	needed = S_IRUSR;
	if (!is_reading(tracee))
		needed |= S_IWUSR;

	/* Always add 'x' bit to directories */
	if (S_ISDIR(perms.st_mode))
		needed |= S_IXUSR;

	/* Patch the permissions only if needed.  Don't count on the ones
	 * that were granted to another tracee, its syscall may be done
	 * first.  */
	mode = perms.st_mode;
	shared_file = find_shared_file(&perms);
	if (shared_file != NULL)
		mode &= shared_file->mode & ~shared_file->granted;
	if ((mode & needed) == needed)
		return;

	/* For stat syscalls: don't touch the mode of the final component.
	 * Nor when it is a file whose name only is about to change, this
	 * takes permissions on its directory.  A directory has to be
	 * writable to be moved into another one though, but not the one a
	 * symlink leads to: it's the symlink that is moved.  */
	if (is_final) {
		switch (get_sysnum(tracee, ORIGINAL)) {
		case PR_link:
		case PR_linkat:
		case PR_rename:
		case PR_renameat:
		case PR_renameat2:
		case PR_unlink:
		case PR_unlinkat:
			if (S_ISDIR(access->lstat->st_mode))
				break;
			return;

		case PR_fstatat64:
		case PR_lstat:
		case PR_lstat64:
		case PR_newfstatat:
		case PR_oldlstat:
		case PR_oldstat:
		case PR_stat:
		case PR_stat64:
		case PR_statfs:
		case PR_statfs64:
		case PR_statx:
			return;

		default:
			break;
		}
	}

	/* Once something has to be changed, grant the same permissions
	 * whatever the syscall is.  Another PRoot may otherwise find only
	 * a part of those it needs, and take this relaxed mode for the
	 * original one, that is, the one to restore.  */
	needed |= S_IWUSR;

	file = use_file(config, path, 0, &perms);
	if (file == NULL)
		return;

	/* Nothing to restore if this file belongs to someone else.  */
	if (   (perms.st_mode & needed) != needed
	    && change_mode(file, perms.st_mode | needed) < 0) {
		release_last_file(config);
		return;
	}

	/* The mode a chmod(2) in progress asks for may have what was just
	 * added, but this has to be taken back if it fails.  */
	file->granted |= needed & ~(file->mode & perms.st_mode);

	/* The next stop of @tracee may be far away, if the exit stage is
	 * skipped.  */
	if (IS_IN_SYSENTER(tracee)) {
		tracee->sysexit_pending = true;
		tracee->restart_how = PTRACE_SYSCALL;
	}
}

/**
 * Adjust some ELF auxiliary vectors.  This function assumes the
 * "argv, envp, auxv" stuff is pointed to by @tracee's stack pointer,
 * as expected right after a successful call to execve(2).
 */
static int adjust_elf_auxv(Tracee *tracee, Config *config)
{
	ElfAuxVector *vectors;
	ElfAuxVector *vector;
	word_t vectors_address;

	vectors_address = get_elf_aux_vectors_address(tracee);
	if (vectors_address == 0)
		return 0;

	vectors = fetch_elf_aux_vectors(tracee, vectors_address);
	if (vectors == NULL)
		return 0;

	for (vector = vectors; vector->type != AT_NULL; vector++) {
		switch (vector->type) {
		case AT_UID:
			vector->value = config->ruid;
			break;

		case AT_EUID:
			vector->value = config->euid;
			break;

		case AT_GID:
			vector->value = config->rgid;
			break;

		case AT_EGID:
			vector->value = config->egid;
			break;

		default:
			break;
		}
	}

	push_elf_aux_vectors(tracee, vectors, vectors_address);

	return 0;
}

static int handle_perm_err_exit_end(Tracee *tracee, Config *config, bool even_if_not_root) {
	word_t result;

	/* Override only permission errors.  */
	result = peek_reg(tracee, CURRENT, SYSARG_RESULT);

#ifdef USERLAND
	/** If the call has been set to PR_void, it "succeeded" in
	 *  altering a meta file correctly.
	 */ 
	if(get_sysnum(tracee, CURRENT) == PR_getuid && (int) result != 0) 
		poke_reg(tracee, SYSARG_RESULT, 0);
	if(get_sysnum(tracee, CURRENT) == PR_void && (int) result != 0) 
		poke_reg(tracee, SYSARG_RESULT, 0);
#endif

	if ((int) result != -EPERM && (int) result != -EACCES)
		return 0;

	/* Force success if the tracee was supposed to have
	 * the capability.  */
	if (even_if_not_root || config->euid == 0) /* TODO: || HAS_CAP(...) */
		poke_reg(tracee, SYSARG_RESULT, 0);

	return 0;
}

/**
 * Make the current syscall of @tracee return @result without letting
 * the kernel run it.  Its result doesn't depend on the kernel, so it
 * is set right now, at the enter stage, which spares the exit stop.
 * This function always returns 0.
 */
static int answer_at_enter(Tracee *tracee, word_t result)
{
	set_sysnum(tracee, PR_void);
	poke_reg(tracee, SYSARG_RESULT, result);
	return 0;
}

/**
 * Ask for the exit stage of the current syscall of @tracee, which is
 * filtered without FILTER_SYSEXIT because its exit stage has work to
 * do in a few cases only.  This function always returns 0.
 */
static int request_sysexit(Tracee *tracee)
{
	tracee->sysexit_pending = true;
	tracee->restart_how = PTRACE_SYSCALL;
	return 0;
}

static int handle_getresuid_exit_end(Tracee *tracee, Config *config, Sysnum sysnum) {
	POKE_MEM_ID(sysnum, SYSARG_1, ruid);
	POKE_MEM_ID(sysnum, SYSARG_2, euid);
	POKE_MEM_ID(sysnum, SYSARG_3, suid);
	return 0;
}

static int handle_getresgid_exit_end(Tracee *tracee, Config *config, Sysnum sysnum) {
	POKE_MEM_ID(sysnum, SYSARG_1, rgid);
	POKE_MEM_ID(sysnum, SYSARG_2, egid);
	POKE_MEM_ID(sysnum, SYSARG_3, sgid);
	return 0;
}

/**
 * Adjust current @tracee's syscall parameters according to @config.
 * This function always returns 0.
 */
static int handle_sysenter_end(Tracee *tracee, Config *config)
{
	word_t sysnum;
	Reg uid_sysarg = SYSARG_2;
	Reg gid_sysarg = SYSARG_3;

	sysnum = get_sysnum(tracee, ORIGINAL);
	switch (sysnum) {

#ifdef USERLAND
	/* handle_open(tracee, fd_sysarg, path_sysarg, flags_sysarg, mode_sysarg, config) */
	/* int openat(int dirfd, const char *pathname, int flags, mode_t mode) */
	case PR_openat:
		return handle_open_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, SYSARG_4, config);
	/* int open(const char *pathname, int flags, mode_t mode) */
	case PR_open:
		return handle_open_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, SYSARG_2, SYSARG_3, config); 
	/* int creat(const char *pathname, mode_t mode) */
	case PR_creat:
		return handle_open_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, IGNORE_SYSARG, SYSARG_2, config);

	/* handle_mk(tracee, fd_sysarg, path_sysarg, mode_sysarg, config) */
	/* int mkdirat(int dirfd, const char *pathname, mode_t mode) */
	case PR_mkdirat:
		return handle_mk_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, config);
	/* int mkdir(const char *pathname, mode_t mode) */
	case PR_mkdir:
		return handle_mk_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, SYSARG_2, config); 

	/* handle_mk(tracee, fd_sysarg, path_sysarg, mode_sysarg, config) */
	/* int mknodat(int dirfd, const char *pathname, mode_t mode, dev_t dev); */
	case PR_mknodat:
		return handle_mk_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, config);
	/* int mknod(const char *pathname, mode_t mode, dev_t dev); */
	case PR_mknod:
		return handle_mk_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, SYSARG_2, config);

	/* handle_unlink(tracee, fd_sysarg, path_sysarg, config) */
	/* int unlinkat(int dirfd, const char *pathname, int flags) */
	case PR_unlinkat:
		return handle_unlink_enter_end(tracee, SYSARG_1, SYSARG_2, config);
	/* int rmdir(const char *pathname */
	case PR_rmdir:
	/* int unlink(const char *pathname) */
	case PR_unlink:
		return handle_unlink_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, config);

	/* handle_rename(tracee, oldfd_sysarg, oldpath_sysarg, newfd_sysarg, newpath_sysarg, config) */
	/* int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) */
	case PR_renameat2:
	/* int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) */
	case PR_renameat:
		return handle_rename_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, SYSARG_4, config);
	/* int rename(const char *oldpath, const char *newpath) */
	case PR_rename:
		return handle_rename_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, IGNORE_SYSARG, SYSARG_2, config);

	/* handle_chmod(tracee, path_sysarg, mode_sysarg, fd_sysarg, dirfd_sysarg, config) */
	/* int chmod(const char *pathname, mode_t mode) */
	case PR_chmod:
		return handle_chmod_enter_end(tracee, SYSARG_1, SYSARG_2, IGNORE_SYSARG, IGNORE_SYSARG, config); 
	/* int fchmod(int fd, mode_t mode) */
	case PR_fchmod: 
		return handle_chmod_enter_end(tracee, IGNORE_SYSARG, SYSARG_2, 
			SYSARG_1, IGNORE_SYSARG, config);
	/* int fchmodat2(int dirfd, const char *pathname, mode_t mode, int flags) */
	case PR_fchmodat2: {
		char path[2];

		/* With AT_EMPTY_PATH, an empty path makes fchmodat2 act on
		 * dirfd itself, as fchmod does.  */
		if ((peek_reg(tracee, ORIGINAL, SYSARG_4) & AT_EMPTY_PATH) != 0
		    && read_string(tracee, path, peek_reg(tracee, CURRENT, SYSARG_2), sizeof(path)) > 0
		    && path[0] == '\0')
			return handle_chmod_enter_end(tracee, IGNORE_SYSARG, SYSARG_3,
				SYSARG_1, IGNORE_SYSARG, config);
	}
		/* Fall through.  */
	/* int fchmodat(int dirfd, const char *pathname, mode_t mode, int flags (unused)) */
	case PR_fchmodat:
		return handle_chmod_enter_end(tracee, SYSARG_2, SYSARG_3, 
			IGNORE_SYSARG, SYSARG_1, config);

	/* handle_acl(tracee, path_sysarg, fd_sysarg, config) */
	/* int setxattr(const char *path, const char *name, const void *value, size_t size, int flags) */
	/* int lsetxattr(const char *path, const char *name, const void *value, size_t size, int flags) */
	case PR_setxattr:
	case PR_lsetxattr:
		return handle_acl_enter_end(tracee, SYSARG_1, IGNORE_SYSARG, config);
	/* int fsetxattr(int fd, const char *name, const void *value, size_t size, int flags) */
	case PR_fsetxattr:
		return handle_acl_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, config);

	/* handle_chown(tracee, path_sysarg, owner_sysarg, group_sysarg, fd_sysarg, dirfd_sysarg, config) */
	/* int chown(const char *pathname, uid_t owner, gid_t group) */
	case PR_chown:
	case PR_chown32:
		return handle_chown_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, 
			IGNORE_SYSARG, IGNORE_SYSARG, config);
	/* int fchown(int fd, uid_t owner, gid_t group) */
	case PR_fchown:
	case PR_fchown32:
		return handle_chown_enter_end(tracee, IGNORE_SYSARG, SYSARG_2, SYSARG_3,
			SYSARG_1, IGNORE_SYSARG, config);
	/* int lchown(const char *pathname, uid_t owner, gid_t group) */
	case PR_lchown:
	case PR_lchown32:
		return handle_chown_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3,
			IGNORE_SYSARG, IGNORE_SYSARG, config);
	/* int fchownat(int dirfd, const char *pathname, uid_t owner, gid_t group, int flags (unused)) */
	case PR_fchownat:
		return handle_chown_enter_end(tracee, SYSARG_2, SYSARG_3, SYSARG_4,
			IGNORE_SYSARG, SYSARG_1, config);

	/* handle_utimensat(tracee, dirfd_sysarg, path_sysarg, times_sysarg, config) */
	/* int utimensat(int dirfd, const char *pathname, const struct timespec times[2], int flags) */
	case PR_utimensat:
		return handle_utimensat_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, config);

	/* handle_access(tracee path_sysarg, mode_sysarg, dirfd_sysarg, config) */
	/* int access(const char *pathname, int mode) */
	case PR_access: 
		return handle_access_enter_end(tracee, SYSARG_1, SYSARG_2, IGNORE_SYSARG, config);
	/* int faccessat(int dirfd, const char *pathname, int mode, int flags) */
	case PR_faccessat:
	case PR_faccessat2:
		return handle_access_enter_end(tracee, SYSARG_2, SYSARG_3, SYSARG_1, config); 

	/* handle_exec(tracee, filename_sysarg, config) */
	case PR_execve:
		return handle_exec_enter_end(tracee, SYSARG_1, config);

	/* handle_link(tracee, olddirfd_sysarg, oldpath_sysarg, newdirfd_sysarg, newpath_sysarg, config) */
	/* int link(const char *oldpath, const char *newpath) */
	case PR_link:
		return handle_link_enter_end(tracee, IGNORE_SYSARG, SYSARG_1, IGNORE_SYSARG, SYSARG_2, config);
	/* int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) */
	case PR_linkat:
		return handle_link_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, SYSARG_4, config);

	/* handle_symlink(tracee, oldpath_sysarg, newdirfd_sysarg, newpath_sysarg, config) */
	/* int symlink(const char *target, const char *linkpath); */
	case PR_symlink:
		return handle_symlink_enter_end(tracee, SYSARG_1, IGNORE_SYSARG, SYSARG_2, config);
	/* int symlinkat(const char *target, int newdirfd, const char *linkpath); */
	case PR_symlinkat:
		return handle_symlink_enter_end(tracee, SYSARG_1, SYSARG_2, SYSARG_3, config);

	/* int fstat(int fd, struct stat *buf); */
	case PR_fstat:
	case PR_fstat64:
		return handle_stat_enter_end(tracee, SYSARG_1);
#endif
	case PR_sendmsg:
		return handle_sendmsg_enter_end(tracee, sysnum);

	/* The socket syscalls of 32-bit x86 programs, see the cases of
	 * the syscalls it stands for.  */
	case PR_socketcall:
		if (is_audit_socket(tracee) || is_peercred_getsockopt(tracee, NULL))
			return request_sysexit(tracee);
		return handle_sendmsg_enter_end(tracee, sysnum);

	case PR_setuid:
	case PR_setuid32:
	case PR_setgid:
	case PR_setgid32:
	case PR_setreuid:
	case PR_setreuid32:
	case PR_setregid:
	case PR_setregid32:
	case PR_setresuid:
	case PR_setresuid32:
	case PR_setresgid:
	case PR_setresgid32:
	case PR_setfsuid:
	case PR_setfsuid32:
	case PR_setfsgid:
	case PR_setfsgid32:
#ifdef USERLAND
 	case PR_umask:
#endif
		/* These syscalls are fully emulated.  */
		set_sysnum(tracee, PR_void);
		return 0;

#ifndef USERLAND
	case PR_fchownat: 
		uid_sysarg = SYSARG_3;
		gid_sysarg = SYSARG_4;
	case PR_chown:
	case PR_chown32:
	case PR_lchown:
	case PR_lchown32:
	case PR_fchown:
	case PR_fchown32:
		return handle_chown_enter_end(tracee, config, uid_sysarg, gid_sysarg);
#endif

#ifndef USERLAND
	case PR_openat: {
		char path[PATH_MAX];
		char prefix[64];
		char *end;
		int fd_num;

		/* Only apply when the tracee has fake root (DAC override). */
		if (config->euid != 0)
			return 0;

		/* Read the translated (host) path from the CURRENT registers.
		 * helper_functions.h is USERLAND-only so use read_string directly. */
		if (read_string(tracee, path,
				peek_reg(tracee, CURRENT, SYSARG_2),
				PATH_MAX) < 0)
			return 0;

		/* Check if the path is /proc/<tracee->pid>/fd/<N>.  This
		 * arises when the guest opens /dev/stderr, /dev/stdout, or
		 * /proc/self/fd/N — e.g. when a log file is a symlink to
		 * /dev/stderr (common in containerised nginx/apache images).
		 * The kernel rejects opening these paths when the underlying
		 * fd target (e.g. a pty owned by root) isn't accessible to
		 * the real non-root uid.  Using dup(N) sidesteps that check
		 * because the fd is already open. */
		snprintf(prefix, sizeof(prefix), "/proc/%d/fd/", tracee->pid);
		if (strncmp(path, prefix, strlen(prefix)) != 0)
			return 0;

		errno = 0;
		fd_num = (int) strtol(path + strlen(prefix), &end, 10);
		if (errno != 0 || end == path + strlen(prefix) || *end != '\0' || fd_num < 0)
			return 0;

		/* If the existing fd was opened with O_PATH, dup() inherits
		 * that flag and lseek/read/write on the duplicate return
		 * EBADF.  This breaks the safe_open() pattern used by e.g.
		 * systemd-machine-id-setup, which opens a file with O_PATH
		 * first and then reopens it via /proc/self/fd/N with real
		 * access flags.  Skip the substitution in that case — the
		 * kernel reopens the underlying file with the requested
		 * flags, and override_permissions() ran during the original
		 * O_PATH open so the file is still accessible to the real
		 * uid. */
		{
			char fdinfo_path[64];
			char line[64];
			unsigned int existing_flags = 0;
			int have_flags = 0;
			int requested_flags = (int) peek_reg(tracee, CURRENT, SYSARG_3);
			struct stat target;
			FILE *fdinfo;

			snprintf(fdinfo_path, sizeof(fdinfo_path),
				 "/proc/%d/fdinfo/%d", tracee->pid, fd_num);
			fdinfo = fopen(fdinfo_path, "r");
			if (fdinfo != NULL) {
				while (fgets(line, sizeof(line), fdinfo) != NULL) {
					if (sscanf(line, "flags: %o", &existing_flags) == 1) {
						have_flags = 1;
						break;
					}
				}
				fclose(fdinfo);
			}
			if (existing_flags & O_PATH)
				return 0;

			/* dup() shares the open file description, so it keeps the
			 * existing access mode instead of the requested one.
			 * Reopening a regular file or memfd with a different mode
			 * is how programs derive a reduced-access handle (e.g. a
			 * read-only memfd to hand to another process); a writable
			 * dup there silently breaks that guarantee.  Let the
			 * kernel do the real reopen for those; keep the dup for
			 * ttys/pipes/sockets, which is what this was added for. */
			if (have_flags
			    && (existing_flags & O_ACCMODE) != (unsigned int) (requested_flags & O_ACCMODE)
			    && stat(path, &target) == 0
			    && S_ISREG(target.st_mode))
				return 0;
		}

		set_sysnum(tracee, PR_dup);
		poke_reg(tracee, SYSARG_1, (word_t) fd_num);
		return 0;
	}
#endif /* ifndef USERLAND */

	/* These syscalls are fully emulated.  Their exit stage, if
	 * any, gives the same results, see handle_sysexit_end().  */
	case PR_getuid:
	case PR_getuid32:
		return answer_at_enter(tracee, config->ruid);

	case PR_getgid:
	case PR_getgid32:
		return answer_at_enter(tracee, config->rgid);

	case PR_geteuid:
	case PR_geteuid32:
		return answer_at_enter(tracee, config->euid);

	case PR_getegid:
	case PR_getegid32:
		return answer_at_enter(tracee, config->egid);

	/* The exit stage of these syscalls has work to do in a single
	 * case each, see handle_sysexit_end() and the functions it
	 * calls.  */
	case PR_prctl:
		if (peek_reg(tracee, ORIGINAL, SYSARG_1) == PR_SET_KEEPCAPS)
			return request_sysexit(tracee);
		return 0;

	case PR_socket:
		if (is_audit_socket(tracee))
			return request_sysexit(tracee);
		return 0;

	case PR_getsockopt:
		if (is_peercred_getsockopt(tracee, NULL))
			return request_sysexit(tracee);
		return 0;

	case PR_setgroups:
	case PR_setgroups32:
	case PR_getgroups:
	case PR_getgroups32:
		/* TODO */
#ifdef USERLAND
	/* TODO: need to actually emulate these */
	//On Android, the system is returning gids that our rootfs knows nothing about
	//which is generating errors
	set_sysnum(tracee, PR_void);
	return 0;
#endif

	default:
		return 0;
	}

	/* Never reached  */
	assert(0);
	return 0;

}

/**
 * Adjust current @tracee's syscall result according to @config.  This
 * function returns -errno if an error occured, otherwise 0.
 */
static int handle_sysexit_end(Tracee *tracee, Config *config)
{
	word_t sysnum;
#ifdef USERLAND
	word_t result;
#endif
#ifndef USERLAND
	Reg stat_sysarg = SYSARG_2;
#endif

	sysnum = get_sysnum(tracee, ORIGINAL);

#ifdef USERLAND
	if ((get_sysnum(tracee, CURRENT) == PR_fstat) || (get_sysnum(tracee, CURRENT) == PR_fstat64)) {
		/* Override only if it succeed.  */
		result = peek_reg(tracee, CURRENT, SYSARG_RESULT);
		if (result != 0)
			return 0;

		/* The 'stat' structure is pointed to by SYSARG_2.  */
		override_stat_owner(tracee, config, peek_reg(tracee, ORIGINAL, SYSARG_2));

		return 0;
	}

	if (((sysnum == PR_fstat) || (sysnum == PR_fstat64)) && (get_sysnum(tracee, CURRENT) == PR_readlinkat)) {
		int status;
		char path[PATH_MAX];
		result = peek_reg(tracee, CURRENT, SYSARG_RESULT);
		poke_reg(tracee, SYSARG_RESULT, 0);
		if ((int)result <= 0)
			return result;
		if (result >= PATH_MAX)
			return -ENAMETOOLONG;

		status = read_data(tracee, path, peek_reg(tracee, MODIFIED, SYSARG_3), result);
		if (status < 0)
			return status;

		path[result] = '\0';

		if ((path[0] != '/') || (result >= strlen(" (deleted)") && strcmp(path + result - strlen(" (deleted)"), " (deleted)") == 0)) {
			register_chained_syscall(tracee, sysnum, peek_reg(tracee, ORIGINAL, SYSARG_1), peek_reg(tracee, ORIGINAL, SYSARG_2), 0, 0, 0, 0);
		} else {
			write_data(tracee, peek_reg(tracee, MODIFIED, SYSARG_3), path, sizeof(path));
#		   if defined(__x86_64__)
				register_chained_syscall(tracee, PR_newfstatat, AT_FDCWD, peek_reg(tracee, MODIFIED, SYSARG_3), peek_reg(tracee, ORIGINAL, SYSARG_2), 0, 0, 0);
#		   else
				register_chained_syscall(tracee, PR_fstatat64, AT_FDCWD, peek_reg(tracee, MODIFIED, SYSARG_3), peek_reg(tracee, ORIGINAL, SYSARG_2), 0, 0, 0);
#		   endif
		}

		return 0;
	}
#endif 

	switch (sysnum) {

	case PR_setuid:
	case PR_setuid32:
		SETXID(uid, ORIGINAL);

	case PR_setgid:
	case PR_setgid32:
		SETXID(gid, ORIGINAL);

	case PR_setreuid:
	case PR_setreuid32:
		SETREXID(uid, ORIGINAL);

	case PR_setregid:
	case PR_setregid32:
		SETREXID(gid, ORIGINAL);

	case PR_setresuid:
	case PR_setresuid32:
		SETRESXID(u, ORIGINAL);

	case PR_setresgid:
	case PR_setresgid32:
		SETRESXID(g, ORIGINAL);

	case PR_setfsuid:
	case PR_setfsuid32:
		SETFSXID(u);

	case PR_setfsgid:
	case PR_setfsgid32:
		SETFSXID(g);

	case PR_prctl: {
		/* Mirror the tracee's PR_SET_KEEPCAPS state.  The real prctl
		 * runs on the kernel; we only observe successful calls so the
		 * fake_id0 cap model stays in sync with what the kernel does
		 * for the tracee (PR_GET_KEEPCAPS is satisfied by the kernel
		 * directly and needs no intercept).  The enter stage asks
		 * for this exit stage only for PR_SET_KEEPCAPS. */
		int op = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
		int result = (int) peek_reg(tracee, CURRENT, SYSARG_RESULT);
		if (result == 0 && op == PR_SET_KEEPCAPS) {
			word_t arg = peek_reg(tracee, ORIGINAL, SYSARG_2);
			config->keep_caps = (arg != 0);
		}
		return 0;
	}

	/* Already answered at the enter stage, their exit stage is
	 * reached only when it is needed anyway, eg. ARM's avoider is
	 * a syscall the kernel really runs.  */
	case PR_getuid:
	case PR_getuid32:
		poke_reg(tracee, SYSARG_RESULT, config->ruid);
		return 0;

	case PR_getgid:
	case PR_getgid32:
		poke_reg(tracee, SYSARG_RESULT, config->rgid);
		return 0;

	case PR_geteuid:
	case PR_geteuid32:
		poke_reg(tracee, SYSARG_RESULT, config->euid);
		return 0;

	case PR_getegid:
	case PR_getegid32:
		poke_reg(tracee, SYSARG_RESULT, config->egid);
		return 0;

	case PR_getresuid:
	case PR_getresuid32:
		return handle_getresuid_exit_end(tracee, config, sysnum);

	case PR_getresgid:
	case PR_getresgid32:
		return handle_getresgid_exit_end(tracee, config, sysnum);

#ifdef USERLAND
	case PR_umask:
		poke_reg(tracee, SYSARG_RESULT, config->umask);
		config->umask = (mode_t) peek_reg(tracee, MODIFIED, SYSARG_1); 
		return 0;

	case PR_setgroups:
	case PR_setgroups32:
	case PR_getgroups:
	case PR_getgroups32:
		/*TODO: need to really emulate*/
		poke_reg(tracee, SYSARG_RESULT, 0);
		return 0;
#endif

	case PR_setdomainname:
	case PR_sethostname:
#ifndef USERLAND
	case PR_setgroups:
	case PR_setgroups32:
#endif
	case PR_mknod:
	case PR_mknodat:
	case PR_capset:
#ifndef USERLAND
	case PR_chmod:
#endif
	case PR_chown:
#ifndef USERLAND
	case PR_fchmod:
#endif
	case PR_fchown:
	case PR_lchown:
	case PR_chown32:
	case PR_fchown32:
	case PR_lchown32:
#ifndef USERLAND
	case PR_fchmodat:
	case PR_fchmodat2:
#endif
	case PR_fchownat: 
		return handle_perm_err_exit_end(tracee, config, false);

#ifdef USERLAND
	case PR_chmod:
	case PR_fchmod:
	case PR_fchmodat:
	case PR_fchmodat2:
		/* Record the new mode once a permission error may have
		 * been turned into a success.  */
		(void) handle_perm_err_exit_end(tracee, config, false);
		return handle_chmod_exit_end(tracee, config);
#endif

	case PR_setxattr:
	case PR_lsetxattr:
	case PR_fsetxattr:
#ifdef USERLAND
		/* Before a permission error is turned into a success: the
		 * ACL, if any, didn't change the mode then.  */
		(void) handle_acl_exit_end(tracee, config);
#endif
		return handle_perm_err_exit_end(tracee, config, true);

	case PR_socket: 
		return handle_socket_exit_end(tracee, config);

	case PR_socketcall:
		switch (peek_reg(tracee, ORIGINAL, SYSARG_1)) {
		case SYS_SOCKET:
			return handle_socket_exit_end(tracee, config);
		case SYS_GETSOCKOPT:
			return handle_getsockopt_exit_end(tracee);
		default:
			return 0;
		}

#ifndef USERLAND
	case PR_fstatat64:
	case PR_newfstatat:
		stat_sysarg = SYSARG_3;
	case PR_stat64:
	case PR_lstat64:
	case PR_fstat64:
	case PR_stat:
	case PR_lstat:
	case PR_fstat: 
		return handle_stat_exit_end(tracee, config, stat_sysarg);
#endif /* ifndef USERLAND */

#ifdef USERLAND
	case PR_fstatat64:
	case PR_newfstatat:
	case PR_stat64:
	case PR_lstat64:
	case PR_fstat64:
	case PR_stat:
	case PR_lstat:
	case PR_fstat: 
		return handle_stat_exit_end(tracee, config, sysnum);
#endif /* ifdef USERLAND */

	case PR_getsockopt:
		return handle_getsockopt_exit_end(tracee);

#ifdef USERLAND
	/* handle_rename_exit_end(tracee, oldpath_sysarg, newpath_sysarg, flags_sysarg, config) */
	case PR_renameat2:
		return handle_rename_exit_end(tracee, SYSARG_2, SYSARG_4, SYSARG_5, config);
	case PR_renameat:
		return handle_rename_exit_end(tracee, SYSARG_2, SYSARG_4, IGNORE_SYSARG, config);
	case PR_rename:
		return handle_rename_exit_end(tracee, SYSARG_1, SYSARG_2, IGNORE_SYSARG, config);

/** Check to see if a meta was created for a file that no longer exists.
 *  If so, delete it.
 */
	case PR_open:
	case PR_openat:
	case PR_creat: {
		int status;
		Reg sysarg;
		char path[PATH_MAX];
		char meta_path[PATH_MAX];

		if(sysnum == PR_open || sysnum == PR_creat)
			sysarg = SYSARG_1;
		else
			sysarg = SYSARG_2;

		status = read_sysarg_path(tracee, path, sysarg, MODIFIED);
		if(status < 0) 
			return status;
		if(status == 1) 
			return 0;

		/* If the file exists, it doesn't matter if a metafile exists. */
		if(path_exists(path) == 0) 
			return 0; 

		status = get_meta_path(path, meta_path);
		if(status < 0) 
			return status;

		/* If the metafile exists and the original file does not, delete it. */
		if(path_exists(meta_path) == 0) 
			status = unlink(meta_path);

		return 0;
	}	
#endif

	default:
		return 0;
	}
}

static int handle_sigsys(Tracee *tracee, Config *config)
{
	word_t sysnum;

	sysnum = get_sysnum(tracee, CURRENT);
	switch (sysnum) {

	case PR_setuid:
	case PR_setuid32:
		SETXID(uid, CURRENT);

	case PR_setgid:
	case PR_setgid32:
		SETXID(gid, CURRENT);

	case PR_setreuid:
	case PR_setreuid32:
		SETREXID(uid, CURRENT);

	case PR_setregid:
	case PR_setregid32:
		SETREXID(gid, CURRENT);

	case PR_setresuid:
	case PR_setresuid32:
		SETRESXID(u, CURRENT);

	case PR_setresgid:
	case PR_setresgid32:
		SETRESXID(g, CURRENT);

	case PR_chroot:
		return apply_emulated_chroot(tracee, peek_reg(tracee, CURRENT, SYSARG_1),
					     config->euid == 0 /* TODO: || HAS_CAP(SYS_CHROOT) */);

	default:
		return 0;
	}
}

static int handle_sysexit_start(Tracee *tracee, Config *config) {
	word_t result = peek_reg(tracee, CURRENT, SYSARG_RESULT);
	word_t sysnum = get_sysnum(tracee, ORIGINAL);
	struct stat mode;
	int status;

	/* The kernel told whether the tracee may make chroot(2) with its
	 * actual credentials (see translate_syscall_enter()), the
	 * emulated ones decide instead.  */
	if (sysnum == PR_chroot) {
		if (tracee->status >= 0 && ((int) result == 0 || (int) result == -EPERM))
			poke_reg(tracee, SYSARG_RESULT,
				 config->euid == 0 /* TODO: || HAS_CAP(SYS_CHROOT) */
				 ? 0 : (word_t) -EPERM);
		return 0;
	}

	if ((int) result < 0 || tracee->status < 0 || sysnum != PR_execve)
		return 0;

	/* This has to be done before PRoot pushes the load
	 * script into tracee's stack.  */
	if (!tracee->skip_proot_loader)
		adjust_elf_auxv(tracee, config);

	/* Linux clears PR_SET_KEEPCAPS on execve. */
	config->keep_caps = false;

	status = stat(tracee->host_exe, &mode);
	if (status < 0)
		return 0; /* Not fatal.  */

	if ((mode.st_mode & S_ISUID) != 0) {
		config->euid = 0;
		config->suid = 0;
		/* Setuid-root binary gives the process fake CAP_SETUID. */
		config->caps_active = true;
	}

	if ((mode.st_mode & S_ISGID) != 0) {
		config->egid = 0;
		config->sgid = 0;
	}

	return 0;
}

/**
 * Handler for this @extension.  It is triggered each time an @event
 * occurred.  See ExtensionEvent for the meaning of @data1 and @data2.
 */
int fake_id0_callback(Extension *extension, ExtensionEvent event, intptr_t data1, intptr_t data2)
{
	switch (event) {
	case INITIALIZATION: {
		const char *uid_string = (const char *) data1;
		const char *gid_string;
		Config *config;
		int uid, gid;

		errno = 0;
		uid = strtol(uid_string, NULL, 10);
		if (errno != 0)
			uid = getuid();

		gid_string = strchr(uid_string, ':');
		if (gid_string == NULL) {
			errno = EINVAL;
		}
		else {
			errno = 0;
			gid = strtol(gid_string + 1, NULL, 10);
		}
		/* Fallback to the current gid if an error occured.  */
		if (errno != 0)
			gid = getgid();

		extension->config = talloc(extension, Config);
		if (extension->config == NULL)
			return -1;

		config = talloc_get_type_abort(extension->config, Config);
		config->ruid  = uid;
		config->euid  = uid;
		config->suid  = uid;
		config->fsuid = uid;
		config->rgid  = gid;
		config->egid  = gid;
		config->sgid  = gid;
		config->fsgid = gid;
		config->caps_active = (uid == 0);
		config->keep_caps = false;
		config->modified_nodes = NULL;
			/* Set the umask to the typical linux value. */
			config->umask = 022;
#ifdef USERLAND
		config->pending_path = NULL;
#endif

		extension->filtered_sysnums = filtered_sysnums;
		return 0;
	}

	case INHERIT_PARENT: /* Inheritable for sub reconfiguration ...  */
		return 1;

	case INHERIT_CHILD: {
		/* Copy the parent configuration to the child.  The
		 * structure should not be shared as uid/gid changes
		 * in one process should not affect other processes.
		 * This assertion is not true for POSIX threads
		 * sharing the same group, however Linux threads never
		 * share uid/gid information.  As a consequence, the
		 * GlibC emulates the POSIX behavior on Linux by
		 * sending a signal to all group threads to cause them
		 * to invoke the system call too.  Finally, PRoot
		 * doesn't have to worry about clone flags.
		 */

		Extension *parent = (Extension *) data1;
		extension->config = talloc_zero(extension, Config);
		if (extension->config == NULL)
			return -1;

		memcpy(extension->config, parent->config, sizeof(Config));

		/* These belong to the parent's current syscall.  */
		((Config *) extension->config)->modified_nodes = NULL;
#ifdef USERLAND
		/* This one belongs to the parent's current syscall.  */
		((Config *) extension->config)->pending_path = NULL;
#endif
		return 0;
	}

	case HOST_PATH: {
		Tracee *tracee = TRACEE(extension);
		Config *config = talloc_get_type_abort(extension->config, Config);

		/* Force permissions if the tracee was supposed to
		 * have the capability.  */
		if (config->euid == 0) /* TODO: || HAS_CAP(DAC_OVERRIDE) */
			override_permissions(tracee, config, (char*) data1,
					(const HostPathAccess *) data2);
		return 0;
	}

#ifdef USERLAND
	/** LINK2SYMLINK is an extension intended to emulate hard links on
	 *  platforms that do not have the capability to create them. In order to
	 *  retain functionality of metafiles, it's necessary to move the metafile
	 *  associated with the file being linked to the end of a symlink chain.
	 */
	case LINK2SYMLINK_RENAME: {
		int status;
		char old_meta[PATH_MAX];
		char new_meta[PATH_MAX];
	
		status = get_meta_path((char *) data1, old_meta);
		if(status < 0)
			return status;

		/* If meta doesn't exist, get out. */
		if(path_exists(old_meta) != 0)
			return 0; 

		status = get_meta_path((char *) data2, new_meta);
		if(status < 0)
			return status;

		status = rename(old_meta, new_meta);
		if(status < 0)
			return status;

		return 0;
	}

	case LINK2SYMLINK_UNLINK: {
		int status;
		char meta_path[PATH_MAX];

		status = get_meta_path((char *) data1, meta_path);
		if(status < 0)
			return status;

		/* If metafile doesn't already exist, get out */
		if(path_exists(meta_path) != 0)
			return 0;

		status = unlink(meta_path);
		if(status < 0) 
			return status;

		return 0;
	}
#endif

	case SYSCALL_ENTER_START:
		/* The syscalls that are blocked by an outer seccomp policy
		 * have no exit stage.  */
		restore_modes(talloc_get_type_abort(extension->config, Config));
		return 0;

	case SYSCALL_ENTER_END: {
		Tracee *tracee = TRACEE(extension);
		Config *config = talloc_get_type_abort(extension->config, Config);
		int status = handle_sysenter_end(tracee, config);

		/* No mode is changed if the translation failed.  */
		if ((int) data1 >= 0 && status >= 0)
			share_chmod_target(tracee, config);

		return status;
	}

#ifdef USERLAND
	case SYSCALL_CHAINED_EXIT:
#endif
	case SYSCALL_EXIT_END: {
		Tracee *tracee = TRACEE(extension);
		Config *config = talloc_get_type_abort(extension->config, Config);
		int status = handle_sysexit_end(tracee, config);

		/* Paths are translated at the exit stage too, by getcwd(2)
		 * for instance.  */
		restore_modes(config);
		return status;
	}

	case SIGSYS_OCC: {
		Tracee *tracee = TRACEE(extension);
		Config *config = talloc_get_type_abort(extension->config, Config);
		word_t sysnum = get_sysnum(tracee, CURRENT);
		int status;

		switch (sysnum) {

		case PR_setuid:
		case PR_setuid32:
		case PR_setgid:
		case PR_setgid32:
		case PR_setreuid:
		case PR_setreuid32:
		case PR_setregid:
		case PR_setregid32:
		case PR_setresuid:
		case PR_setresuid32:
		case PR_setresgid:
		case PR_setresgid32:
		case PR_chroot:
			status = handle_sigsys(tracee, config);
			if (status < 0)
				return status;
			break;

		default:
			return 0;
		}

		return 1; 

	}

	case SYSCALL_EXIT_START: {
		Tracee *tracee = TRACEE(extension);
		Config *config = talloc_get_type_abort(extension->config, Config);

		forget_failed_chmod(tracee, config);
		restore_modes(config);
		return handle_sysexit_start(tracee, config);
	}

	case STATX_SYSCALL: {
		Tracee *tracee = TRACEE(extension);
		Config *config = talloc_get_type_abort(extension->config, Config);

		return fake_id0_handle_statx_syscall(tracee, config, data1);
	}

	default:
		return 0;
	}
}

#undef POKE_MEM_ID
#undef SETXID
#undef UNSET_ID
#undef UNCHANGED_ID
#undef SETREXID
#undef EQUALS_ANY_ID
#undef SETRESXID
#undef SETFSXID
