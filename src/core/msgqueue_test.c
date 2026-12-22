//
// Copyright 2026 Ugur Celik <info@uc.surf>
// Copyright 2026 shikokuchuo <53399081+shikokuchuo@users.noreply.github.com>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

#include "msgqueue.h"

#include "../testing/nuts.h"

static nng_msg *
make_msg(const char *s)
{
	nng_msg *m;

	NUTS_PASS(nng_msg_alloc(&m, 0));
	NUTS_PASS(nng_msg_append(m, s, strlen(s) + 1));
	return (m);
}

static nng_aio *
make_aio(nng_duration timeout)
{
	nng_aio *aio;

	NUTS_PASS(nng_aio_alloc(&aio, NULL, NULL));
	nng_aio_set_timeout(aio, timeout);
	return (aio);
}

static void
expect_aio_msg(nng_aio *aio, const char *s)
{
	nng_msg *m;

	NUTS_PASS(nng_aio_result(aio));
	m = nng_aio_get_msg(aio);
	NUTS_ASSERT(m != NULL);
	NUTS_TRUE(nng_msg_len(m) == strlen(s) + 1);
	NUTS_TRUE(memcmp(nng_msg_body(m), s, strlen(s) + 1) == 0);
	nng_msg_free(m);
}

static void
expect_msg(nni_msgq *mq, const char *s)
{
	nng_aio *aio;

	aio = make_aio(NNG_DURATION_DEFAULT);
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	expect_aio_msg(aio, s);
	nng_aio_free(aio);
}

// Shrinking a backlog that sits on the last ring slot must wrap mq_get
// when it reaches mq_alloc, matching the other wrap checks in
// msgqueue.c. Otherwise the cursor lands one past mq_msgs and the
// next get (or a further drain) reads a wild pointer.
void
test_resize_shrink_wraps_get(void)
{
	nni_msgq *mq;

	// cap 5 => mq_alloc is 7, valid indices 0..6
	NUTS_PASS(nni_msgq_init(&mq, 5));

	// Advance the read cursor to the last slot (index 6). Each
	// put/get pair moves both cursors by one. tryput is used so
	// the message is queued rather than handed to a waiter.
	for (int i = 0; i < 6; i++) {
		NUTS_PASS(nni_msgq_tryput(mq, make_msg("warmup")));
		expect_msg(mq, "warmup");
	}

	// First message occupies slot 6; the second wraps to slot 0.
	// Shrinking to 0 drains while len > cap+1, so "first" is
	// discarded and "second" must still be readable.
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("first")));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("second")));
	NUTS_PASS(nni_msgq_resize(mq, 0));

	expect_msg(mq, "second");
	nni_msgq_fini(mq);
}

static void
test_zero_timeout_put(void)
{
	nni_msgq *mq;
	nng_aio  *aio;
	nng_msg  *msg;

	NUTS_PASS(nni_msgq_init(&mq, 1));
	aio = make_aio(NNG_DURATION_ZERO);
	nng_aio_set_msg(aio, make_msg("buffered"));
	nni_msgq_aio_put(mq, aio);
	nng_aio_wait(aio);
	NUTS_PASS(nng_aio_result(aio));
	NUTS_ASSERT(nng_aio_get_msg(aio) == NULL);
	nng_aio_free(aio);
	expect_msg(mq, "buffered");

	NUTS_PASS(nni_msgq_tryput(mq, make_msg("queued")));
	aio = make_aio(NNG_DURATION_ZERO);
	msg = make_msg("blocked");
	nng_aio_set_msg(aio, msg);
	nni_msgq_aio_put(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ETIMEDOUT);
	NUTS_ASSERT(nng_aio_get_msg(aio) == msg);
	nng_aio_free(aio);
	nng_msg_free(msg);
	nni_msgq_fini(mq);
}

static void
test_zero_timeout_get(void)
{
	nni_msgq *mq;
	nng_aio  *aio;

	NUTS_PASS(nni_msgq_init(&mq, 1));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("buffered")));
	aio = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	expect_aio_msg(aio, "buffered");
	nng_aio_free(aio);

	aio = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ETIMEDOUT);
	NUTS_ASSERT(nng_aio_get_msg(aio) == NULL);
	nng_aio_free(aio);
	nni_msgq_fini(mq);
}

static void
test_zero_timeout_waiting_peers(void)
{
	nni_msgq *mq;
	nng_aio  *reader;
	nng_aio  *writer;

	NUTS_PASS(nni_msgq_init(&mq, 0));
	reader = make_aio(NNG_DURATION_INFINITE);
	nni_msgq_aio_get(mq, reader);
	writer = make_aio(NNG_DURATION_ZERO);
	nng_aio_set_msg(writer, make_msg("reader"));
	nni_msgq_aio_put(mq, writer);
	nng_aio_wait(writer);
	NUTS_PASS(nng_aio_result(writer));
	nng_aio_wait(reader);
	NUTS_ASSERT(nng_aio_get_msg(writer) == NULL);
	expect_aio_msg(reader, "reader");
	nng_aio_free(reader);
	nng_aio_free(writer);

	writer = make_aio(NNG_DURATION_INFINITE);
	nng_aio_set_msg(writer, make_msg("writer"));
	nni_msgq_aio_put(mq, writer);
	reader = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, reader);
	nng_aio_wait(reader);
	NUTS_PASS(nng_aio_result(reader));
	nng_aio_wait(writer);
	NUTS_PASS(nng_aio_result(writer));
	NUTS_ASSERT(nng_aio_get_msg(writer) == NULL);
	expect_aio_msg(reader, "writer");
	nng_aio_free(reader);
	nng_aio_free(writer);
	nni_msgq_fini(mq);
}

NUTS_TESTS = {
	{ "msgq resize shrink wraps get", test_resize_shrink_wraps_get },
	{ "msgq zero timeout put", test_zero_timeout_put },
	{ "msgq zero timeout get", test_zero_timeout_get },
	{ "msgq zero timeout waiting peers", test_zero_timeout_waiting_peers },
	{ NULL, NULL },
};
