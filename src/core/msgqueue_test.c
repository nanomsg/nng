//
// Copyright 2026 Ugur Celik <info@uc.surf>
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

static void
expect_msg(nni_msgq *mq, const char *s)
{
	nng_aio *aio;
	nng_msg *m;

	NUTS_PASS(nng_aio_alloc(&aio, NULL, NULL));
	nni_msgq_aio_get(mq, aio);
	nng_aio_wait(aio);
	NUTS_PASS(nng_aio_result(aio));
	m = nng_aio_get_msg(aio);
	NUTS_ASSERT(m != NULL);
	NUTS_TRUE(nng_msg_len(m) == strlen(s) + 1);
	NUTS_TRUE(memcmp(nng_msg_body(m), s, strlen(s) + 1) == 0);
	nng_msg_free(m);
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

NUTS_TESTS = {
	{ "msgq resize shrink wraps get", test_resize_shrink_wraps_get },
	{ NULL, NULL },
};
