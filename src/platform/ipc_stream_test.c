//
// Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
// Copyright 2018 Capitar IT Group BV <info@capitar.com>
// Copyright 2018 Devolutions <info@devolutions.net>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#endif

#include <nng/nng.h>

#include "../../src/testing/nuts.h"

static void
test_local_stream(const char *scheme)
{
	nng_stream_dialer   *d = NULL;
	nng_stream_listener *l = NULL;
	char                *url;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_aio             *maio = NULL;
	nng_stream          *c1   = NULL;
	nng_stream          *c2   = NULL;
	nng_aio             *aio1;
	nng_aio             *aio2;
	nng_iov              iov;
	char                 buf1[5];
	char                 buf2[5];
	const nng_sockaddr  *sap;

	NUTS_ADDR(url, scheme);
	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&maio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&aio1, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&aio2, NULL, NULL));

	NUTS_PASS(nng_stream_listener_alloc(&l, url));
	NUTS_PASS(nng_stream_listener_listen(l));

	NUTS_PASS(nng_stream_dialer_alloc(&d, url));
	nng_stream_dialer_dial(d, daio);
	nng_stream_listener_accept(l, laio);

	nng_aio_wait(daio);
	NUTS_PASS(nng_aio_result(daio));
	nng_aio_wait(laio);
	NUTS_PASS(nng_aio_result(laio));

	c1 = nng_aio_get_output(daio, 0);
	c2 = nng_aio_get_output(laio, 0);
	NUTS_TRUE(c1 != NULL);
	NUTS_TRUE(c2 != NULL);

	// This relies on send completing for
	// for just 5 bytes, and on recv doing
	// the same.  Technically this isn't
	// guaranteed, but it would be weird
	// to split such a small payload.
	memcpy(buf1, "TEST", 5);
	memset(buf2, 0, 5);
	iov.iov_buf = buf1;
	iov.iov_len = 5;

	nng_aio_set_iov(aio1, 1, &iov);

	iov.iov_buf = buf2;
	iov.iov_len = 5;
	nng_aio_set_iov(aio2, 1, &iov);
	nng_stream_send(c1, aio1);
	nng_stream_recv(c2, aio2);
	nng_aio_wait(aio1);
	nng_aio_wait(aio2);

	NUTS_PASS(nng_aio_result(aio1));
	NUTS_TRUE(nng_aio_count(aio1) == 5);

	NUTS_PASS(nng_aio_result(aio2));
	NUTS_TRUE(nng_aio_count(aio2) == 5);

	NUTS_TRUE(memcmp(buf1, buf2, 5) == 0);

	sap = nng_stream_self_addr(c2);
	NUTS_TRUE(sap->s_ipc.sa_family == NNG_AF_IPC);
	NUTS_MATCH(sap->s_ipc.sa_path, url + strlen(scheme) + 3);

	nng_aio_free(aio1);
	nng_aio_free(aio2);
	nng_aio_free(daio);
	nng_aio_free(laio);
	nng_aio_free(maio);

	nng_stream_listener_close(l);
	nng_stream_dialer_close(d);
	nng_stream_listener_stop(l);
	nng_stream_dialer_stop(d);
	nng_stream_listener_free(l);
	nng_stream_dialer_free(d);
	nng_stream_close(c1);
	nng_stream_free(c1);
	nng_stream_close(c2);
	nng_stream_free(c2);
}

void
test_ipc_stream(void)
{
#if defined(NNG_PLATFORM_WINDOWS) && !defined(NNG_HAVE_UNIX_SOCKETS)
	char                *url;
	nng_stream_listener *l = NULL;

	NUTS_ADDR(url, "ipc");
	NUTS_FAIL(nng_stream_listener_alloc(&l, url), NNG_ENOTSUP);
#else
	test_local_stream("ipc");
#endif
}

void
test_unix_stream(void)
{
#if defined(NNG_PLATFORM_WINDOWS) && !defined(NNG_HAVE_UNIX_SOCKETS)
	char                *url;
	nng_stream_listener *l = NULL;

	NUTS_ADDR(url, "unix");
	NUTS_FAIL(nng_stream_listener_alloc(&l, url), NNG_ENOTSUP);
#else
	test_local_stream("unix");
#endif
}

void
test_winpipe_stream(void)
{
#ifdef NNG_PLATFORM_WINDOWS
	test_local_stream("winpipe");
#else
	NUTS_SKIP("Not Windows");
#endif
}

void
test_ipc_no_connect(void)
{
#ifdef NNG_PLATFORM_POSIX
	nng_stream_dialer   *d = NULL;
	nng_stream_listener *l = NULL;
	char                *url;
	nng_aio             *daio = NULL;

	NUTS_ADDR(url, "ipc");
	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));

	NUTS_PASS(nng_stream_listener_alloc(&l, url));
	NUTS_PASS(nng_stream_listener_listen(l));
	nng_aio_set_timeout(daio, 100);

	NUTS_PASS(nng_stream_dialer_alloc(&d, url));
	NUTS_PASS(nng_stream_dialer_set_bool(d, "test-no-connect", true));
	nng_stream_dialer_dial(d, daio);

	nng_aio_wait(daio);
	NUTS_FAIL(nng_aio_result(daio), NNG_ETIMEDOUT);

	nng_aio_free(daio);
	nng_stream_dialer_free(d);
	nng_stream_listener_free(l);
#else
	NUTS_SKIP("Not POSIX");
#endif
}

void
test_ipc_listen_activation(void)
{
#if defined(NNG_PLATFORM_POSIX)
	nng_stream_listener *l1;
	nng_stream_listener *l2;
	char                *addr;
	int                  fd;
	nng_aio             *aio1;
	nng_aio             *aio2;
	nng_stream_dialer   *d;
	nng_stream          *c1, *c2;

	NUTS_ADDR(addr, "ipc");
	NUTS_PASS(nng_aio_alloc(&aio1, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&aio2, NULL, NULL));

	nng_aio_set_timeout(aio1, 20000);
	nng_aio_set_timeout(aio2, 20000);

	NUTS_PASS(nng_stream_listener_alloc(&l1, addr));
	NUTS_PASS(nng_stream_listener_listen(l1));

	NUTS_PASS(nng_stream_dialer_alloc(&d, addr));

	NUTS_PASS(nng_stream_listener_get_int(l1, NNG_OPT_LISTEN_FD, &fd));
	fd = dup(fd);
	// dupe this because we need to separate the file descriptors to
	// prevent confusion when we clean up (only one FD can be registered at
	// a time!)
	NUTS_ASSERT(fd >= -1);
	NUTS_PASS(nng_stream_listener_alloc(&l2, addr));
	NUTS_PASS(nng_stream_listener_set_int(l2, NNG_OPT_LISTEN_FD, fd));
	nng_stream_dialer_dial(d, aio2);
	nng_stream_listener_accept(l2, aio1);

	nng_aio_wait(aio1);
	nng_aio_wait(aio2);

	NUTS_PASS(nng_aio_result(aio1));
	NUTS_PASS(nng_aio_result(aio2));

	c1 = nng_aio_get_output(aio1, 0);
	c2 = nng_aio_get_output(aio2, 0);

	char    buf1[4];
	char    buf2[4];
	nng_iov iov1;
	nng_iov iov2;

	iov1.iov_buf = buf1;
	iov1.iov_len = sizeof(buf1);

	iov2.iov_buf = buf2;
	iov2.iov_len = sizeof(buf2);

	nng_aio_set_iov(aio1, 1, &iov1);
	nng_aio_set_iov(aio2, 1, &iov2);

	snprintf(buf1, sizeof(buf1), "abc");

	nng_stream_send(c1, aio1);
	nng_stream_recv(c2, aio2);

	nng_aio_wait(aio1);
	nng_aio_wait(aio2);

	NUTS_PASS(nng_aio_result(aio1));
	NUTS_PASS(nng_aio_result(aio2));

	NUTS_MATCH(buf1, buf2);

	nng_stream_listener_free(l1);
	nng_stream_listener_free(l2);
	nng_stream_dialer_free(d);
	nng_stream_free(c1);
	nng_stream_free(c2);
	nng_aio_free(aio1);
	nng_aio_free(aio2);
#else
	NUTS_SKIP("Not POSIX");
#endif
}

void
test_ipc_listen_activation_busy(void)
{
#if defined(NNG_PLATFORM_POSIX)
	nng_stream_listener *l1;
	int                  fd;
	char                *addr;

	NUTS_ADDR(addr, "ipc");
	NUTS_PASS(nng_stream_listener_alloc(&l1, addr));
	NUTS_PASS(nng_stream_listener_listen(l1));
	NUTS_PASS(nng_stream_listener_get_int(l1, NNG_OPT_LISTEN_FD, &fd));
	NUTS_FAIL(
	    nng_stream_listener_set_int(l1, NNG_OPT_LISTEN_FD, fd), NNG_EBUSY);
	nng_stream_listener_free(l1);
#else
	NUTS_SKIP("Not POSIX");
#endif
}

void
test_ipc_listen_activation_closed(void)
{
#if defined(NNG_PLATFORM_POSIX)
	nng_stream_listener *l1;
	nng_stream_listener *l2;
	int                  fd;
	char                *addr;

	NUTS_ADDR(addr, "ipc");
	NUTS_PASS(nng_stream_listener_alloc(&l1, "ipc:///"));
	NUTS_PASS(nng_stream_listener_alloc(&l2, addr));
	NUTS_PASS(nng_stream_listener_listen(l2));
	NUTS_PASS(nng_stream_listener_get_int(l2, NNG_OPT_LISTEN_FD, &fd));
	nng_stream_listener_close(l1);
	NUTS_FAIL(nng_stream_listener_set_int(l1, NNG_OPT_LISTEN_FD, fd),
	    NNG_ECLOSED);
	nng_stream_listener_free(l1);
	nng_stream_listener_free(l2);
#else
	NUTS_SKIP("Not POSIX");
#endif
}

void
test_ipc_listen_activation_wrong_family(void)
{
#if !defined(NNG_PLATFORM_POSIX) || !defined(NNG_TRANSPORT_TCP)
	NUTS_SKIP("Not POSIX or no TCP");
#else
	nng_stream_listener *l1;
	nng_stream_listener *l2;
	int                  fd;
	char                *addr;

	NUTS_ADDR(addr, "tcp");
	NUTS_PASS(nng_stream_listener_alloc(&l1, "ipc:///"));
	NUTS_PASS(nng_stream_listener_alloc(&l2, addr));
	NUTS_PASS(nng_stream_listener_listen(l2));
	NUTS_PASS(nng_stream_listener_get_int(l2, NNG_OPT_LISTEN_FD, &fd));
	NUTS_FAIL(nng_stream_listener_set_int(l1, NNG_OPT_LISTEN_FD, fd),
	    NNG_EADDRINVAL);
	nng_stream_listener_free(l1);
	nng_stream_listener_free(l2);
#endif
}

void
test_ipc_listen_activation_bogus_fd(void)
{
#if defined(NNG_PLATFORM_POSIX)
	nng_stream_listener *l1;

	NUTS_PASS(nng_stream_listener_alloc(&l1, "ipc:///"));
	NUTS_FAIL(nng_stream_listener_set_int(l1, NNG_OPT_LISTEN_FD, 12345),
	    NNG_ECLOSED);
	nng_stream_listener_free(l1);
#else
	NUTS_SKIP("Not POSIX");
#endif
}

void
test_ipc_listen_activation_bad_arg(void)
{
#if defined(NNG_PLATFORM_POSIX)
	nng_stream_listener *l1;

	NUTS_PASS(nng_stream_listener_alloc(&l1, "ipc:///"));
	NUTS_FAIL(nng_stream_listener_set_bool(l1, NNG_OPT_LISTEN_FD, false),
	    NNG_EBADTYPE);
	nng_stream_listener_free(l1);
#else
	NUTS_SKIP("Not POSIX");
#endif
}

// Verifies the platform iov clamp handles cumulative iov totals exceeding
// INT_MAX without triggering EINVAL (macOS/XNU sendmsg).  We build an
// oversized iov cheaply by referencing a single chunk 8 times; peak memory
// stays at ~256 MiB.  Not meaningful on Windows: named-pipe IPC uses
// WriteFile (no scatter/gather) and already clamps writes to 16 MiB.
void
test_ipc_stream_iov_exceeds_int_max(void)
{
#ifndef NNG_PLATFORM_POSIX
	NUTS_SKIP("Not POSIX");
#elif SIZE_MAX <= UINT32_MAX
	NUTS_SKIP("Requires 64-bit size_t");
#else
	nng_stream_dialer   *d = NULL;
	nng_stream_listener *l = NULL;
	char                *url;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_aio             *saio = NULL;
	nng_stream          *c1   = NULL;
	nng_stream          *c2   = NULL;

	NUTS_ADDR(url, "ipc");
	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&saio, NULL, NULL));

	NUTS_PASS(nng_stream_listener_alloc(&l, url));
	NUTS_PASS(nng_stream_listener_listen(l));

	NUTS_PASS(nng_stream_dialer_alloc(&d, url));
	nng_stream_dialer_dial(d, daio);
	nng_stream_listener_accept(l, laio);

	nng_aio_wait(daio);
	NUTS_PASS(nng_aio_result(daio));
	nng_aio_wait(laio);
	NUTS_PASS(nng_aio_result(laio));

	c1 = nng_aio_get_output(daio, 0);
	c2 = nng_aio_get_output(laio, 0);

	// 8 x (INT_MAX/8 + 1) = INT_MAX + 1: cumulative iov just clears the
	// 32-bit signed kernel cap while committing only ~256 MiB of memory.
	const size_t per = ((size_t) INT_MAX / 8) + 1;
	char        *buf = malloc(per);
	NUTS_ASSERT(buf != NULL);
	memset(buf, 'A', per);

	nng_iov iov[8];
	for (int i = 0; i < 8; i++) {
		iov[i].iov_buf = buf;
		iov[i].iov_len = per;
	}
	NUTS_PASS(nng_aio_set_iov(saio, 8, iov));

	// The peer never drains, so guard against any hang in the first
	// sendmsg by bounding the wait.  Normal completion is sub-second.
	nng_aio_set_timeout(saio, 10000);
	nng_stream_send(c1, saio);
	nng_aio_wait(saio);

	// sendmsg only moves what fits in SO_SNDBUF, but it must not fail.
	// Before the fix, macOS rejected the oversized iov with EINVAL.
	NUTS_PASS(nng_aio_result(saio));
	NUTS_TRUE(nng_aio_count(saio) > 0);
	NUTS_TRUE(nng_aio_count(saio) <= (size_t) INT_MAX);

	free(buf);
	nng_aio_free(saio);
	nng_aio_free(daio);
	nng_aio_free(laio);
	nng_stream_listener_close(l);
	nng_stream_dialer_close(d);
	nng_stream_listener_stop(l);
	nng_stream_dialer_stop(d);
	nng_stream_listener_free(l);
	nng_stream_dialer_free(d);
	nng_stream_close(c1);
	nng_stream_free(c1);
	nng_stream_close(c2);
	nng_stream_free(c2);
#endif
}

#ifdef NNG_PLATFORM_POSIX
// Non-blocking AF_UNIX stream socket.  SOCK_NONBLOCK is not available
// on every POSIX system (for example macOS), so set it with fcntl().
static int
nb_unix_socket(void)
{
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd >= 0) {
		int fl = fcntl(fd, F_GETFL, 0);
		if ((fl < 0) || (fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0)) {
			close(fd);
			return -1;
		}
	}
	return fd;
}

#endif

// Regression test for a dial whose first connect() returns EAGAIN because
// the listen backlog is full.  The dial must complete once the backlog drains.
static void
test_ipc_dial_backlog_full(void)
{
#ifdef NNG_PLATFORM_POSIX
	nng_stream_dialer   *d = NULL;
	nng_stream_listener *l = NULL;
	char                *url;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_stream          *c    = NULL;
	struct sockaddr_un   sa;
	int                  fds[1024];
	int                  nfds = 0;

	NUTS_ADDR(url, "ipc");
	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));

	NUTS_PASS(nng_stream_listener_alloc(&l, url));
	NUTS_PASS(nng_stream_listener_listen(l));

	// Fill the kernel accept queue with raw non-blocking connects until
	// the next connect() would not complete at once.
	memset(&sa, 0, sizeof(sa));
	sa.sun_family = AF_UNIX;
	NUTS_TRUE(strlen(url + strlen("ipc://")) < sizeof(sa.sun_path));
	strcpy(sa.sun_path, url + strlen("ipc://"));
	while (nfds < 1024) {
		int fd = nb_unix_socket();
		NUTS_TRUE(fd >= 0);
		if (connect(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
			close(fd);
			break;
		}
		fds[nfds++] = fd;
	}
	NUTS_TRUE(nfds > 0);

	NUTS_PASS(nng_stream_dialer_alloc(&d, url));
	nng_aio_set_timeout(daio, 3000);
	nng_stream_dialer_dial(d, daio);

	// Drain the backlog after a short delay, so the pending connect can
	// complete.  Accept until nothing is queued any more.
	nng_msleep(300);
	nng_aio_set_timeout(laio, 20);
	for (;;) {
		nng_stream_listener_accept(l, laio);
		nng_aio_wait(laio);
		if (nng_aio_result(laio) != 0) {
			break;
		}
		c = nng_aio_get_output(laio, 0);
		nng_stream_close(c);
		nng_stream_free(c);
	}

	nng_aio_wait(daio);
	NUTS_PASS(nng_aio_result(daio));
	c = nng_aio_get_output(daio, 0);
	NUTS_TRUE(c != NULL);
	nng_stream_close(c);
	nng_stream_free(c);

	for (int i = 0; i < nfds; i++) {
		close(fds[i]);
	}
	nng_aio_free(daio);
	nng_aio_free(laio);
	nng_stream_dialer_free(d);
	nng_stream_listener_free(l);
#else
	NUTS_SKIP("Not POSIX");
#endif
}

static void
test_ipc_dial_close_pending(void)
{
#ifdef NNG_PLATFORM_POSIX
	// Stress: close a dialer while its dial is pending on a full backlog,
	// while the backlog is draining so the poll callback can fire.
	for (int iter = 0; iter < 50; iter++) {
		nng_stream_dialer   *d = NULL;
		nng_stream_listener *l = NULL;
		char                *url;
		nng_aio             *daio = NULL;
		nng_aio             *laio = NULL;
		nng_stream          *c    = NULL;
		struct sockaddr_un   sa;
		int                  fds[1024];
		int                  nfds = 0;

		NUTS_ADDR(url, "ipc");
		NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
		NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
		NUTS_PASS(nng_stream_listener_alloc(&l, url));
		NUTS_PASS(nng_stream_listener_listen(l));

		memset(&sa, 0, sizeof(sa));
		sa.sun_family = AF_UNIX;
		strcpy(sa.sun_path, url + strlen("ipc://"));
		while (nfds < 1024) {
			int fd = nb_unix_socket();
			NUTS_TRUE(fd >= 0);
			if (connect(fd, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
				close(fd);
				break;
			}
			fds[nfds++] = fd;
		}

		NUTS_PASS(nng_stream_dialer_alloc(&d, url));
		nng_aio_set_timeout(daio, 3000);
		nng_stream_dialer_dial(d, daio);

		// Free one slot so the pending dial becomes writable.
		nng_aio_set_timeout(laio, 1000);
		nng_stream_listener_accept(l, laio);
		nng_aio_wait(laio);
		if (nng_aio_result(laio) == 0) {
			c = nng_aio_get_output(laio, 0);
			nng_stream_close(c);
			nng_stream_free(c);
		}

		// Close the dialer while the dial may still be pending.
		nng_stream_dialer_free(d);
		nng_aio_wait(daio);
		c = nng_aio_get_output(daio, 0);
		if (nng_aio_result(daio) == 0 && c != NULL) {
			nng_stream_close(c);
			nng_stream_free(c);
		}

		for (int i = 0; i < nfds; i++) {
			close(fds[i]);
		}
		nng_aio_free(daio);
		nng_aio_free(laio);
		nng_stream_listener_free(l);
	}
#else
	NUTS_SKIP("Not POSIX");
#endif
}

NUTS_TESTS = {
	{ "ipc stream", test_ipc_stream },
	{ "unix stream", test_unix_stream },
	{ "winpipe stream", test_winpipe_stream },
	{ "ipc no connect", test_ipc_no_connect },
	{ "ipc dial backlog full", test_ipc_dial_backlog_full },
	{ "ipc dial close pending", test_ipc_dial_close_pending },
	{ "ipc socket activation", test_ipc_listen_activation },
	{ "ipc socket activation busy", test_ipc_listen_activation_busy },
	{ "ipc socket activation closed", test_ipc_listen_activation_closed },
	{ "ipc socket activation wrong family",
	    test_ipc_listen_activation_wrong_family },
	{ "ipc socket activation bogus fd",
	    test_ipc_listen_activation_bogus_fd },
	{ "ipc socket activation bad arg",
	    test_ipc_listen_activation_bad_arg },
	{ "ipc stream iov exceeds INT_MAX",
	    test_ipc_stream_iov_exceeds_int_max },
	{ NULL, NULL },
};
