//
// Copyright 2026 Ugur Celik <info@uc.surf>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

#include "aio.h"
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

static void
test_zero_timeout_queued_writer(void)
{
	nni_msgq *mq;
	nng_aio  *reader;
	nng_aio  *older;
	nng_aio  *aio;
	nng_msg  *msg;

	NUTS_PASS(nni_msgq_init(&mq, 1));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("buffered")));
	older = make_aio(NNG_DURATION_INFINITE);
	nng_aio_set_msg(older, make_msg("older"));
	nni_msgq_aio_put(mq, older);

	reader = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, reader);
	nng_aio_wait(reader);
	expect_aio_msg(reader, "buffered");
	nng_aio_free(reader);

	aio = make_aio(NNG_DURATION_ZERO);
	msg = make_msg("newer");
	nng_aio_set_msg(aio, msg);
	nni_msgq_aio_put(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ETIMEDOUT);
	NUTS_TRUE(!nni_aio_list_active(aio));
	NUTS_ASSERT(nng_aio_get_msg(aio) == msg);
	nng_aio_wait(older);
	NUTS_PASS(nng_aio_result(older));
	NUTS_ASSERT(nng_aio_get_msg(older) == NULL);

	nni_msgq_close(mq);
	nng_aio_wait(aio);
	nng_aio_free(older);
	nng_aio_free(aio);
	nng_msg_free(msg);
	nni_msgq_fini(mq);
}

static void
test_zero_timeout_queued_writers_complete(void)
{
	nni_msgq *mq;
	nng_aio  *reader;
	nng_aio  *older;
	nng_aio  *aio;
	nng_msg  *older_msg;
	nng_msg  *msg;
	nng_msg  *attached;

	NUTS_PASS(nni_msgq_init(&mq, 2));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("first")));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("second")));
	older     = make_aio(NNG_DURATION_INFINITE);
	older_msg = make_msg("older");
	nng_aio_set_msg(older, older_msg);
	nni_msgq_aio_put(mq, older);

	reader = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, reader);
	nng_aio_wait(reader);
	expect_aio_msg(reader, "first");
	nng_aio_free(reader);
	reader = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, reader);
	nng_aio_wait(reader);
	expect_aio_msg(reader, "second");
	nng_aio_free(reader);

	aio = make_aio(NNG_DURATION_ZERO);
	msg = make_msg("newer");
	nng_aio_set_msg(aio, msg);
	nni_msgq_aio_put(mq, aio);
	nng_aio_wait(aio);
	NUTS_PASS(nng_aio_result(aio));
	if (nni_aio_list_active(older)) {
		nni_msgq_close(mq);
	}
	nng_aio_wait(older);
	NUTS_PASS(nng_aio_result(older));
	if ((nng_aio_result(aio) == NNG_OK) &&
	    (nng_aio_result(older) == NNG_OK)) {
		expect_msg(mq, "older");
		expect_msg(mq, "newer");
	}

	nni_msgq_close(mq);
	attached = nng_aio_get_msg(older);
	NUTS_TRUE(attached == NULL);
	if (attached != NULL) {
		nng_msg_free(older_msg);
	}
	attached = nng_aio_get_msg(aio);
	NUTS_TRUE(attached == NULL);
	if (attached != NULL) {
		nng_msg_free(msg);
	}
	nng_aio_free(older);
	nng_aio_free(aio);
	nni_msgq_fini(mq);
}

static void
test_zero_timeout_stopped(void)
{
	nni_msgq *mq;
	nng_aio  *aio;
	nng_msg  *msg;
	nng_msg  *attached;

	NUTS_PASS(nni_msgq_init(&mq, 1));
	aio = make_aio(NNG_DURATION_ZERO);
	msg = make_msg("stopped");
	nng_aio_set_msg(aio, msg);
	nng_aio_stop(aio);
	nni_msgq_aio_put(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ESTOPPED);
	attached = nng_aio_get_msg(aio);
	NUTS_TRUE(attached == msg);
	nng_aio_free(aio);
	if (attached != NULL) {
		nng_msg_free(msg);
	}
	nni_msgq_close(mq);
	nni_msgq_fini(mq);

	NUTS_PASS(nni_msgq_init(&mq, 1));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("buffered")));
	aio = make_aio(NNG_DURATION_ZERO);
	nng_aio_stop(aio);
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ESTOPPED);
	nng_aio_free(aio);

	aio = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	NUTS_PASS(nng_aio_result(aio));
	msg = nng_aio_get_msg(aio);
	NUTS_TRUE(msg != NULL);
	if (msg != NULL) {
		NUTS_TRUE(nng_msg_len(msg) == strlen("buffered") + 1);
		NUTS_TRUE(memcmp(nng_msg_body(msg), "buffered",
		              strlen("buffered") + 1) == 0);
		nng_msg_free(msg);
	}
	nng_aio_free(aio);
	nni_msgq_fini(mq);
}

static void
test_zero_timeout_expired(void)
{
	nni_msgq *mq;
	nng_aio  *aio;
	nng_msg  *msg;
	nng_msg  *attached;

	NUTS_PASS(nni_msgq_init(&mq, 1));
	aio = make_aio(NNG_DURATION_ZERO);
	msg = make_msg("expired");
	nng_aio_set_msg(aio, msg);
	nng_aio_set_expire(aio, nng_clock());
	nni_msgq_aio_put(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ETIMEDOUT);
	attached = nng_aio_get_msg(aio);
	NUTS_TRUE(attached == msg);
	nng_aio_free(aio);
	if (attached != NULL) {
		nng_msg_free(msg);
	}
	nni_msgq_close(mq);
	nni_msgq_fini(mq);

	NUTS_PASS(nni_msgq_init(&mq, 1));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("buffered")));
	aio = make_aio(NNG_DURATION_ZERO);
	nng_aio_set_expire(aio, nng_clock());
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ETIMEDOUT);
	msg = nng_aio_get_msg(aio);
	NUTS_TRUE(msg == NULL);
	if (msg != NULL) {
		nng_msg_free(msg);
	}
	nng_aio_free(aio);
	nni_msgq_fini(mq);
}

static void
test_closed_aio(void)
{
	nni_msgq *mq;
	nng_aio  *aio;
	nng_msg  *msg;
	nng_msg  *attached;

	NUTS_PASS(nni_msgq_init(&mq, 2));
	nni_msgq_close(mq);
	for (int i = 0; i < 2; i++) {
		aio = make_aio(
		    i == 0 ? NNG_DURATION_ZERO : NNG_DURATION_DEFAULT);
		msg = make_msg("closed");
		nng_aio_set_msg(aio, msg);
		nni_msgq_aio_put(mq, aio);
		nng_aio_wait(aio);
		NUTS_FAIL(nng_aio_result(aio), NNG_ECLOSED);
		attached = nng_aio_get_msg(aio);
		NUTS_TRUE(attached == msg);
		nng_aio_free(aio);
		if (attached != NULL) {
			nng_msg_free(msg);
		}
	}

	aio = make_aio(NNG_DURATION_ZERO);
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	NUTS_FAIL(nng_aio_result(aio), NNG_ECLOSED);
	msg = nng_aio_get_msg(aio);
	NUTS_TRUE(msg == NULL);
	if (msg != NULL) {
		nng_msg_free(msg);
	}
	nng_aio_free(aio);
	nni_msgq_fini(mq);
}

static void
count_cb(void *arg)
{
	(*(int *) arg)++;
}

static void
test_closed_stopping_callback(void)
{
	nni_msgq *mq;
	nng_aio  *aio;
	nng_msg  *msg   = make_msg("closed");
	int       count = 0;

	NUTS_PASS(nni_msgq_init(&mq, 1));
	NUTS_PASS(nng_aio_alloc(&aio, count_cb, &count));
	nni_msgq_close(mq);
	nni_aio_close(aio);
	nng_aio_set_msg(aio, msg);
	nni_msgq_aio_put(mq, aio);
	nng_aio_wait(aio);
	NUTS_TRUE(count == 1);
	NUTS_FAIL(nng_aio_result(aio), NNG_ESTOPPED);
	NUTS_TRUE(nng_aio_get_msg(aio) == msg);
	nng_aio_free(aio);
	nng_msg_free(msg);
	nni_msgq_fini(mq);
}

static void
check_blocked_writer_admitted(bool resize)
{
	nni_msgq *mq;
	nng_aio  *writer;

	NUTS_PASS(nni_msgq_init(&mq, 1));
	NUTS_PASS(nni_msgq_tryput(mq, make_msg("first")));
	writer = make_aio(1000);
	nng_aio_set_msg(writer, make_msg("second"));
	nni_msgq_aio_put(mq, writer);
	if (resize) {
		NUTS_PASS(nni_msgq_resize(mq, 2));
	} else {
		expect_msg(mq, "first");
	}
	nng_aio_wait(writer);
	NUTS_PASS(nng_aio_result(writer));
	NUTS_ASSERT(nng_aio_get_msg(writer) == NULL);
	if (resize) {
		expect_msg(mq, "first");
	}
	expect_msg(mq, "second");
	nng_aio_free(writer);
	nni_msgq_fini(mq);
}

static void
test_get_admits_writer(void)
{
	check_blocked_writer_admitted(false);
}

static void
test_resize_admits_writer(void)
{
	check_blocked_writer_admitted(true);
}

NUTS_TESTS = {
	{ "msgq resize shrink wraps get", test_resize_shrink_wraps_get },
	{ "msgq zero timeout put", test_zero_timeout_put },
	{ "msgq zero timeout get", test_zero_timeout_get },
	{ "msgq zero timeout waiting peers", test_zero_timeout_waiting_peers },
	{ "msgq zero timeout queued writer", test_zero_timeout_queued_writer },
	{ "msgq zero timeout queued writers complete",
	    test_zero_timeout_queued_writers_complete },
	{ "msgq zero timeout stopped", test_zero_timeout_stopped },
	{ "msgq zero timeout expired", test_zero_timeout_expired },
	{ "msgq closed aio", test_closed_aio },
	{ "msgq closed stopping callback", test_closed_stopping_callback },
	{ "msgq get admits writer", test_get_admits_writer },
	{ "msgq resize admits writer", test_resize_admits_writer },
	{ NULL, NULL },
};
