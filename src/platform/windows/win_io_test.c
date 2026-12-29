//
// Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

#include <nng/nng.h>
#include <nuts.h>
#include <windows.h>

// Socket I/O must not use an hEvent in its OVERLAPPED: Windows cancels an
// overlapped socket operation carrying an event when the thread that issued
// it exits.  Starting an AIO from a short-lived thread must still succeed.

typedef struct {
	nng_stream_listener *listener;
	nng_aio             *aio;
} win_io_accept_arg;

static DWORD WINAPI
win_io_start_accept(LPVOID arg)
{
	win_io_accept_arg *a = arg;
	nng_stream_listener_accept(a->listener, a->aio);
	return (0);
}

typedef struct {
	nng_stream *conn;
	nng_aio    *aio;
	nng_iov     iov;
	char        buf[16];
} win_io_recv_arg;

static DWORD WINAPI
win_io_start_recv(LPVOID arg)
{
	win_io_recv_arg *a = arg;
	nng_stream_recv(a->conn, a->aio);
	return (0);
}

void
test_win_io_accept_issuing_thread_exits(void)
{
	nng_stream_listener *l;
	nng_stream_dialer  *d;
	nng_aio            *accept_aio;
	nng_aio            *dial_aio;
	win_io_accept_arg   arg;
	HANDLE              thr;
	char                uri[64];
	char               *addr;
	int                 port;

	NUTS_ADDR_ZERO(addr, "tcp");
	NUTS_PASS(nng_stream_listener_alloc(&l, addr));
	NUTS_PASS(nng_stream_listener_listen(l));
	NUTS_PASS(nng_stream_listener_get_int(l, NNG_OPT_BOUND_PORT, &port));
	NUTS_TRUE(port > 0);
	snprintf(uri, sizeof(uri), "tcp://127.0.0.1:%d", port);

	NUTS_PASS(nng_aio_alloc(&accept_aio, NULL, NULL));
	arg.listener = l;
	arg.aio      = accept_aio;
	thr          = CreateThread(NULL, 0, win_io_start_accept, &arg, 0, NULL);
	NUTS_TRUE(thr != NULL);
	NUTS_TRUE(WaitForSingleObject(thr, INFINITE) == WAIT_OBJECT_0);
	CloseHandle(thr);
	// Let the exited thread's pending I/O be cancelled (if hEvent is set).
	nng_msleep(100);

	NUTS_PASS(nng_stream_dialer_alloc(&d, uri));
	NUTS_PASS(nng_aio_alloc(&dial_aio, NULL, NULL));
	nng_stream_dialer_dial(d, dial_aio);

	nng_aio_wait(dial_aio);
	NUTS_PASS(nng_aio_result(dial_aio));
	nng_aio_wait(accept_aio);
	NUTS_PASS(nng_aio_result(accept_aio));

	nng_aio_free(dial_aio);
	nng_stream_dialer_free(d);
	nng_aio_free(accept_aio);
	nng_stream_listener_close(l);
	nng_stream_listener_free(l);
}

void
test_win_io_recv_issuing_thread_exits(void)
{
	nng_stream_listener *l;
	nng_stream_dialer  *d;
	nng_stream         *sc;
	nng_stream         *cc;
	nng_aio            *accept_aio;
	nng_aio            *dial_aio;
	nng_aio            *recv_aio;
	nng_aio            *send_aio;
	nng_iov             iov;
	win_io_recv_arg     arg;
	HANDLE              thr;
	char                uri[64];
	char               *addr;
	int                 port;
	char                payload[] = "PING";

	NUTS_ADDR_ZERO(addr, "tcp");
	NUTS_PASS(nng_stream_listener_alloc(&l, addr));
	NUTS_PASS(nng_stream_listener_listen(l));
	NUTS_PASS(nng_stream_listener_get_int(l, NNG_OPT_BOUND_PORT, &port));
	NUTS_TRUE(port > 0);
	snprintf(uri, sizeof(uri), "tcp://127.0.0.1:%d", port);

	NUTS_PASS(nng_aio_alloc(&accept_aio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&dial_aio, NULL, NULL));
	NUTS_PASS(nng_stream_dialer_alloc(&d, uri));
	nng_stream_listener_accept(l, accept_aio);
	nng_stream_dialer_dial(d, dial_aio);
	nng_aio_wait(accept_aio);
	NUTS_PASS(nng_aio_result(accept_aio));
	nng_aio_wait(dial_aio);
	NUTS_PASS(nng_aio_result(dial_aio));
	sc = nng_aio_get_output(accept_aio, 0);
	cc = nng_aio_get_output(dial_aio, 0);
	NUTS_TRUE(sc != NULL);
	NUTS_TRUE(cc != NULL);

	NUTS_PASS(nng_aio_alloc(&recv_aio, NULL, NULL));
	memset(arg.buf, 0, sizeof(arg.buf));
	arg.iov.iov_buf = arg.buf;
	arg.iov.iov_len = sizeof(payload);
	NUTS_PASS(nng_aio_set_iov(recv_aio, 1, &arg.iov));
	arg.conn = sc;
	arg.aio  = recv_aio;
	thr      = CreateThread(NULL, 0, win_io_start_recv, &arg, 0, NULL);
	NUTS_TRUE(thr != NULL);
	NUTS_TRUE(WaitForSingleObject(thr, INFINITE) == WAIT_OBJECT_0);
	CloseHandle(thr);
	nng_msleep(100);

	NUTS_PASS(nng_aio_alloc(&send_aio, NULL, NULL));
	iov.iov_buf = payload;
	iov.iov_len = sizeof(payload);
	NUTS_PASS(nng_aio_set_iov(send_aio, 1, &iov));
	nng_stream_send(cc, send_aio);
	nng_aio_wait(send_aio);
	NUTS_PASS(nng_aio_result(send_aio));

	nng_aio_wait(recv_aio);
	NUTS_PASS(nng_aio_result(recv_aio));
	NUTS_TRUE(memcmp(arg.buf, payload, sizeof(payload)) == 0);

	nng_aio_free(send_aio);
	nng_aio_free(recv_aio);
	nng_stream_close(sc);
	nng_stream_free(sc);
	nng_stream_close(cc);
	nng_stream_free(cc);
	nng_aio_free(dial_aio);
	nng_stream_dialer_free(d);
	nng_aio_free(accept_aio);
	nng_stream_listener_close(l);
	nng_stream_listener_free(l);
}

NUTS_TESTS = {
	{ "win io accept issuing thread exits",
	    test_win_io_accept_issuing_thread_exits },
	{ "win io recv issuing thread exits",
	    test_win_io_recv_issuing_thread_exits },
	{ NULL, NULL },
};
