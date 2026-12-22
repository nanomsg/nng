//
// Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

#define nni_resolv tcp_test_resolv
#define nni_tcp_dial tcp_test_dial
#include "tcp.c"
#undef nni_tcp_dial
#undef nni_resolv

#define TEST_INIT                              \
	do {                                     \
		nng_init_params params = { 0 };    \
		params.num_task_threads = 2;       \
		params.max_task_threads = 2;       \
		(void) nng_init(&params);           \
	} while (0)
#include "../testing/nuts.h"

static int resolver_calls;
static int dial_calls;

void
tcp_test_resolv(nni_resolv_item *item, nni_aio *aio)
{
	NNI_ARG_UNUSED(item);
	resolver_calls++;
	nni_aio_reset(aio);
}

void
tcp_test_dial(nni_tcp_dialer *d, const nng_sockaddr *sa, nni_aio *aio)
{
	NNI_ARG_UNUSED(d);
	NNI_ARG_UNUSED(sa);
	NNI_ARG_UNUSED(aio);
	dial_calls++;
}

typedef struct {
	nng_mtx *mtx;
	nng_cv  *cv;
	int      entered;
	bool     release;
} task_gate;

static void
task_gate_cb(void *arg)
{
	task_gate *gate = arg;

	nng_mtx_lock(gate->mtx);
	gate->entered++;
	nng_cv_wake(gate->cv);
	while (!gate->release) {
		nng_cv_wait(gate->cv);
	}
	nng_mtx_unlock(gate->mtx);
}

typedef struct {
	nng_stream stream;
	bool       freed;
} test_stream;

static void
test_stream_free(void *arg)
{
	((test_stream *) arg)->freed = true;
}

static void
test_stream_noop(void *arg)
{
	NNI_ARG_UNUSED(arg);
}

static void
test_stream_io(void *arg, nng_aio *aio)
{
	NNI_ARG_UNUSED(arg);
	NNI_ARG_UNUSED(aio);
}

static nng_err
test_stream_get(void *arg, const char *name, void *buf, size_t *szp, nni_type t)
{
	NNI_ARG_UNUSED(arg);
	NNI_ARG_UNUSED(name);
	NNI_ARG_UNUSED(buf);
	NNI_ARG_UNUSED(szp);
	NNI_ARG_UNUSED(t);
	return NNG_ENOTSUP;
}

static const nng_sockaddr *
test_stream_addr(void *arg)
{
	NNI_ARG_UNUSED(arg);
	return NULL;
}

static nng_err
test_stream_cert(void *arg, nng_tls_cert **cert)
{
	NNI_ARG_UNUSED(arg);
	NNI_ARG_UNUSED(cert);
	return NNG_ENOTSUP;
}

static void
test_stream_init(test_stream *stream)
{
	memset(stream, 0, sizeof(*stream));
	stream->stream.s_free      = test_stream_free;
	stream->stream.s_close     = test_stream_noop;
	stream->stream.s_stop      = test_stream_noop;
	stream->stream.s_recv      = test_stream_io;
	stream->stream.s_send      = test_stream_io;
	stream->stream.s_get       = test_stream_get;
	stream->stream.s_peer_addr = test_stream_addr;
	stream->stream.s_self_addr = test_stream_addr;
	stream->stream.s_peer_cert = test_stream_cert;
}

void
test_tcp_dial_cancel_pending_completion(void)
{
	nng_stream_dialer *pub;
	tcp_dialer        *d;
	nng_aio           *a;
	nng_aio           *b;
	nng_aio           *block1;
	nng_aio           *block2;
	task_gate          gate = { 0 };
	test_stream        stream;
	nng_err            a_result;
	bool               b_busy;
	bool               stream_freed;
	void              *b_output;

	test_stream_init(&stream);
	resolver_calls = 0;
	dial_calls     = 0;
	NUTS_PASS(nng_mtx_alloc(&gate.mtx));
	NUTS_PASS(nng_cv_alloc(&gate.cv, gate.mtx));
	NUTS_PASS(nng_aio_alloc(&block1, task_gate_cb, &gate));
	NUTS_PASS(nng_aio_alloc(&block2, task_gate_cb, &gate));
	NUTS_PASS(nng_aio_alloc(&a, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&b, NULL, NULL));
	NUTS_PASS(nng_stream_dialer_alloc(&pub, "tcp://127.0.0.1:80"));
	d = (tcp_dialer *) pub;

	nng_sleep_aio(0, block1);
	nng_sleep_aio(0, block2);
	nng_mtx_lock(gate.mtx);
	while (gate.entered != 2) {
		nng_cv_wait(gate.cv);
	}
	nng_mtx_unlock(gate.mtx);

	nni_mtx_lock(&d->mtx);
	NUTS_TRUE(nni_aio_start(a, tcp_dial_cancel, d));
	nni_list_append(&d->conaios, a);
	nni_mtx_unlock(&d->mtx);

	d->con_state = TCP_AIO_PENDING;
	NUTS_TRUE(nni_aio_start(&d->conaio, NULL, NULL));
	nni_aio_set_output(&d->conaio, 0, &stream.stream);
	nni_aio_finish(&d->conaio, NNG_OK, 0);
	nng_aio_cancel(a);
	tcp_dialer_dial(d, b);

	nng_mtx_lock(gate.mtx);
	gate.release = true;
	nng_cv_wake(gate.cv);
	nng_mtx_unlock(gate.mtx);

	nni_aio_wait(&d->conaio);
	nng_aio_wait(a);
	a_result     = nng_aio_result(a);
	b_busy       = nng_aio_busy(b);
	b_output     = nng_aio_get_output(b, 0);
	stream_freed = stream.freed;

	nng_aio_cancel(b);
	nng_aio_wait(b);
	nng_stream_dialer_free(pub);
	if (!stream.freed) {
		nng_stream_free(&stream.stream);
	}
	nng_aio_free(a);
	nng_aio_free(b);
	nng_aio_free(block1);
	nng_aio_free(block2);
	nng_cv_free(gate.cv);
	nng_mtx_free(gate.mtx);

	NUTS_FAIL(a_result, NNG_ECANCELED);
	NUTS_TRUE(b_busy);
	NUTS_NULL(b_output);
	NUTS_TRUE(stream_freed);
	NUTS_TRUE(resolver_calls == 1);
}

void
test_tcp_dial_cancel_pending_resolution(void)
{
	nng_stream_dialer *pub;
	tcp_dialer        *d;
	nng_aio           *a;
	nng_aio           *b;
	nng_aio           *block1;
	nng_aio           *block2;
	task_gate          gate = { 0 };
	nng_err            a_result;
	bool               b_busy;
	int                calls;
	int                dials;

	resolver_calls = 0;
	dial_calls     = 0;
	NUTS_PASS(nng_mtx_alloc(&gate.mtx));
	NUTS_PASS(nng_cv_alloc(&gate.cv, gate.mtx));
	NUTS_PASS(nng_aio_alloc(&block1, task_gate_cb, &gate));
	NUTS_PASS(nng_aio_alloc(&block2, task_gate_cb, &gate));
	NUTS_PASS(nng_aio_alloc(&a, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&b, NULL, NULL));
	NUTS_PASS(nng_stream_dialer_alloc(&pub, "tcp://127.0.0.1:80"));
	d = (tcp_dialer *) pub;

	nng_sleep_aio(0, block1);
	nng_sleep_aio(0, block2);
	nng_mtx_lock(gate.mtx);
	while (gate.entered != 2) {
		nng_cv_wait(gate.cv);
	}
	nng_mtx_unlock(gate.mtx);

	nni_mtx_lock(&d->mtx);
	NUTS_TRUE(nni_aio_start(a, tcp_dial_cancel, d));
	nni_list_append(&d->conaios, a);
	nni_mtx_unlock(&d->mtx);

	d->res_state = TCP_AIO_PENDING;
	NUTS_TRUE(nni_aio_start(&d->resaio, NULL, NULL));
	nni_aio_finish(&d->resaio, NNG_OK, 0);
	nng_aio_cancel(a);
	tcp_dialer_dial(d, b);

	nng_mtx_lock(gate.mtx);
	gate.release = true;
	nng_cv_wake(gate.cv);
	nng_mtx_unlock(gate.mtx);

	nni_aio_wait(&d->resaio);
	nng_aio_wait(a);
	a_result = nng_aio_result(a);
	b_busy   = nng_aio_busy(b);
	calls    = resolver_calls;
	dials    = dial_calls;

	nng_aio_cancel(b);
	nng_aio_wait(b);
	nng_stream_dialer_free(pub);
	nng_aio_free(a);
	nng_aio_free(b);
	nng_aio_free(block1);
	nng_aio_free(block2);
	nng_cv_free(gate.cv);
	nng_mtx_free(gate.mtx);

	NUTS_FAIL(a_result, NNG_ECANCELED);
	NUTS_TRUE(b_busy);
	NUTS_TRUE(calls == 1);
	NUTS_TRUE(dials == 0);
}

NUTS_TESTS = {
	{ "tcp dial cancel pending completion",
	    test_tcp_dial_cancel_pending_completion },
	{ "tcp dial cancel pending resolution",
	    test_tcp_dial_cancel_pending_resolution },
	{ NULL, NULL },
};
