/*
 * handle_full.c — Proper handle_manager with devoptab_list NULL guards
 *
 * Based on devkitPro libsysbase handle_manager.c (newlib-4.6.0 patch).
 * Source: https://github.com/devkitPro/buildscripts/
 *          blob/master/patches/newlib-4.6.0.20260123-5.patch
 *
 * Key changes over original:
 *  1. NULL-guard ALL devoptab_list[handle->device] accesses
 *  2. Lock-free: atomic release/acquire for store/load; CAS for slot allocation
 *  3. Standalone handle table
 */
#include <sys/iosupport.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>

#define MAX_HANDLES 1024
#define HANDLE_DEAD  ((unsigned int)-1)

static __handle __stdin_handle  = {0, 1, NULL};
static __handle __stdout_handle = {1, 1, NULL};
static __handle __stderr_handle = {2, 1, NULL};

static __handle* handles[MAX_HANDLES] = {
	&__stdin_handle,
	&__stdout_handle,
	&__stderr_handle
};

static void __free_handle(__handle *handle) {
	if (NULL != handle
	&& handle != &__stdin_handle
	&& handle != &__stdout_handle
	&& handle != &__stderr_handle) {
		free(handle);
	}
}

void __release_handle(int fd) {
	if (fd < 0 || fd >= MAX_HANDLES || fd <= 2) return;
	__handle *h = __atomic_exchange_n(&handles[fd], NULL, __ATOMIC_ACQ_REL);
	if (h) {
		unsigned int dev = h->device;
		if (dev < STD_MAX && devoptab_list[dev] && devoptab_list[dev]->close_r)
			devoptab_list[dev]->close_r(_REENT, h->fileStruct);
		/* Mark dead — caller may still hold pointer from __get_handle */
		h->device = HANDLE_DEAD;
	}
}

int __alloc_handle(int device) {
	size_t size = sizeof(__handle);
	if (device < STD_MAX && devoptab_list[device])
		size += devoptab_list[device]->structSize;

	__handle *h = malloc(size);
	if (!h) { errno = ENOMEM; return -1; }

	/* Init fields BEFORE making visible to __get_handle */
	h->refcount = 1;
	h->device = device;
	h->fileStruct = (void *)&h[1];

	/* CAS-loop to find and claim a free slot */
	for (int i = 3; i < MAX_HANDLES; i++) {
		__handle *expected = NULL;
		if (__atomic_compare_exchange_n(&handles[i], &expected, h,
		    0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
			return i;
		}
	}
	/* No free slot */
	free(h);
	errno = ENFILE;
	return -1;
}

__handle *__get_handle(int fd) {
	if (fd < 0 || fd >= MAX_HANDLES) return NULL;
	__handle *h = __atomic_load_n(&handles[fd], __ATOMIC_ACQUIRE);
	if (h && h->device == HANDLE_DEAD) return NULL;
	return h;
}

int dup(int oldfd) {
	if (oldfd < 0 || oldfd >= MAX_HANDLES || !__get_handle(oldfd)) {
		errno = EBADF; return -1;
	}
	for (int i = 3; i < MAX_HANDLES; i++) {
		__handle *expected = NULL;
		if (__atomic_compare_exchange_n(&handles[i], &expected,
		    handles[oldfd], 0, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) {
			__atomic_fetch_add(&handles[oldfd]->refcount, 1, __ATOMIC_RELAXED);
			return i;
		}
	}
	errno = ENFILE; return -1;
}

int dup2(int oldfd, int newfd) {
	if (newfd < 0 || newfd >= MAX_HANDLES || oldfd < 0 || oldfd >= MAX_HANDLES) {
		errno = EBADF; return -1;
	}
	if (newfd == oldfd) return newfd;

	__handle *oldh = __get_handle(oldfd);
	if (!oldh) { errno = EBADF; return -1; }

	/* Exchange handles[newfd] with oldh */
	__handle *prev = __atomic_exchange_n(&handles[newfd], oldh, __ATOMIC_ACQ_REL);
	__atomic_fetch_add(&oldh->refcount, 1, __ATOMIC_RELAXED);

	if (prev) {
		int ref = __atomic_sub_fetch(&prev->refcount, 1, __ATOMIC_RELAXED);
		if (ref == 0) {
			unsigned int dev = prev->device;
			if (dev < STD_MAX && devoptab_list[dev] && devoptab_list[dev]->close_r) {
				_REENT->deviceData = devoptab_list[dev]->deviceData;
				devoptab_list[dev]->close_r(_REENT, prev->fileStruct);
			}
			prev->device = HANDLE_DEAD;
		}
	}
	return newfd;
}

int _close_r(struct _reent *ptr, int fd) {
	if (fd < 0 || fd >= MAX_HANDLES) {
		ptr->_errno = EBADF; return -1;
	}
	__handle *h = __atomic_exchange_n(&handles[fd], NULL, __ATOMIC_ACQ_REL);
	if (!h) { ptr->_errno = EBADF; return -1; }

	int ref = __atomic_sub_fetch(&h->refcount, 1, __ATOMIC_RELAXED);
	if (ref == 0) {
		int ret = 0;
		unsigned int dev = h->device;
		const char *devname = (dev < STD_MAX && devoptab_list[dev]) ? devoptab_list[dev]->name : "?";
		fprintf(stderr, "[NB-CLOSE] fd=%d dev=%u(%s) refcount→0\n", fd, dev, devname);
		if (dev < STD_MAX && devoptab_list[dev] && devoptab_list[dev]->close_r) {
			ptr->deviceData = devoptab_list[dev]->deviceData;
			ret = devoptab_list[dev]->close_r(ptr, h->fileStruct);
		}
		/* Mark dead instead of freeing — __get_handle still holds pointers */
		h->device = HANDLE_DEAD;
		return ret;
	}
	return 0;
}

int _socketGetFd(int fd) {
	__handle *h = __get_handle(fd);
	if (!h) { errno = EBADF; return -1; }
	unsigned int dev = h->device;
	if (dev >= STD_MAX || !devoptab_list[dev]) { errno = EBADF; return -1; }
	if (strcmp(devoptab_list[dev]->name, "soc") != 0) { errno = ENOTSOCK; return -1; }
	return *(int *)h->fileStruct;
}

/* Safe _write_r with devoptab_list NULL guard and dead-handle protection */
_ssize_t _write_r(struct _reent *r, int fileDesc, const void *ptr, size_t len) {
	__handle *handle = __get_handle(fileDesc);
	if (NULL == handle) { r->_errno = EBADF; return -1; }
	unsigned int dev = handle->device;
	if (dev < STD_MAX && devoptab_list[dev] && devoptab_list[dev]->write_r) {
		r->deviceData = devoptab_list[dev]->deviceData;
		return devoptab_list[dev]->write_r(r, handle->fileStruct, ptr, len);
	}
	r->_errno = ENOSYS;
	return -1;
}

/* Safe _read_r with devoptab_list NULL guard and dead-handle protection */
_ssize_t _read_r(struct _reent *r, int fileDesc, void *ptr, size_t len) {
	__handle *handle = __get_handle(fileDesc);
	if (NULL == handle) { r->_errno = EBADF; return -1; }
	unsigned int dev = handle->device;
	if (dev < STD_MAX && devoptab_list[dev] && devoptab_list[dev]->read_r) {
		r->deviceData = devoptab_list[dev]->deviceData;
		return devoptab_list[dev]->read_r(r, handle->fileStruct, ptr, len);
	}
	r->_errno = ENOSYS;
	return -1;
}
