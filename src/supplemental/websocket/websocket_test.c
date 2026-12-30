//
// Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
// Copyright 2018 Capitar IT Group BV <info@capitar.com>
// Copyright 2026 yss25 <https://github.com/yss25>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//
#include <string.h>

#include <nng/nng.h>

#include "../../core/aio.h"
#include "sha1.h"
#include "websocket.h"

#include "../../testing/nuts.h"

void
test_websocket_wildcard(void)
{
	nng_stream_dialer   *d    = NULL;
	nng_stream_listener *l    = NULL;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_aio             *aio1 = NULL;
	nng_aio             *aio2 = NULL;
	nng_stream          *c1   = NULL;
	nng_stream          *c2   = NULL;
	nng_iov              iov;
	char                 buf1[8];
	char                 buf2[8];
	char                 uri[64];
	const nng_sockaddr  *sap1;
	const nng_sockaddr  *sap2;
	int                  port;

	NUTS_PASS(nng_stream_listener_alloc(&l, "ws://127.0.0.1:0/test"));

	NUTS_PASS(nng_stream_listener_listen(l));

	// Let's get the port we're going to use to dial.
	NUTS_PASS(nng_stream_listener_get_int(l, NNG_OPT_BOUND_PORT, &port));
	NUTS_TRUE(port != 0);

	(void) snprintf(uri, sizeof(uri), "ws://127.0.0.1:%d/test", port);

	NUTS_PASS(nng_stream_dialer_alloc(&d, uri));
	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&aio1, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&aio2, NULL, NULL));
	nng_aio_set_timeout(daio, 5000); // 5 seconds
	nng_aio_set_timeout(laio, 5000);
	nng_aio_set_timeout(aio1, 5000);
	nng_aio_set_timeout(aio2, 5000);

	nng_stream_dialer_dial(d, daio);
	nng_stream_listener_accept(l, laio);

	nng_aio_wait(laio);
	nng_aio_wait(daio);

	NUTS_PASS(nng_aio_result(laio));
	NUTS_PASS(nng_aio_result(daio));
	c1 = nng_aio_get_output(laio, 0);
	c2 = nng_aio_get_output(daio, 0);
	NUTS_TRUE(c1 != NULL);
	NUTS_TRUE(c2 != NULL);

	//  Let's compare the peer addresses
	sap2 = nng_stream_peer_addr(c2);
	NUTS_TRUE(sap2->s_family == NNG_AF_INET);
	NUTS_TRUE(nuts_be32(sap2->s_in.sa_addr) == 0x7F000001u);
	NUTS_TRUE(sap2->s_in.sa_port != 0);

	sap1 = nng_stream_peer_addr(c1);
	sap2 = nng_stream_self_addr(c2);
	NUTS_TRUE(sap1->s_family == sap2->s_family);
	NUTS_TRUE(sap1->s_in.sa_addr == sap2->s_in.sa_addr);
	NUTS_TRUE(sap1->s_in.sa_port == sap2->s_in.sa_port);

	// This relies on send completing for for just 5 bytes, and on
	// recv doing the same.  Technically this isn't/ guaranteed, but
	// it would be weird to split such a small payload.

	memcpy(buf1, "TEST", 5);
	memset(buf2, 0, 5);
	iov.iov_buf = buf1;
	iov.iov_len = 5;
	NUTS_PASS(nng_aio_set_iov(aio1, 1, &iov));

	iov.iov_buf = buf2;
	iov.iov_len = 5;
	NUTS_PASS(nng_aio_set_iov(aio2, 1, &iov));

	nng_stream_send(c1, aio1);
	nng_stream_recv(c2, aio2);
	nng_aio_wait(aio1);
	nng_aio_wait(aio2);

	NUTS_PASS(nng_aio_result(aio1));
	NUTS_TRUE(nng_aio_count(aio1) == 5);

	NUTS_PASS(nng_aio_result(aio2));
	NUTS_TRUE(nng_aio_count(aio2) == 5);
	NUTS_TRUE(memcmp(buf1, buf2, 5) == 0);

	nng_stream_close(c1);
	nng_stream_close(c2);
	nng_stream_stop(c1);
	nng_stream_stop(c2);
	nng_stream_free(c1);
	nng_stream_free(c2);
	nng_stream_listener_stop(l);
	nng_stream_dialer_stop(d);
	nng_aio_free(daio);
	nng_aio_free(laio);
	nng_aio_free(aio1);
	nng_aio_free(aio2);
	nng_stream_listener_free(l);
	nng_stream_dialer_free(d);
}

void
test_websocket_conn_props(void)
{
	nng_stream_dialer   *d = NULL;
	nng_stream_listener *l = NULL;
	const nng_sockaddr  *sap1;
	const nng_sockaddr  *sap2;
	size_t               sz;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_stream          *c1   = NULL;
	nng_stream          *c2   = NULL;
	char                 uri[64];
	bool                 on;
	const char          *str;
	uint16_t             port;
	int                  rv;

	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	nng_aio_set_timeout(daio, 5000); // 5 seconds
	nng_aio_set_timeout(laio, 5000);

	for (int i = 0; i < 256; i++) {
		port = nuts_next_port();
		(void) snprintf(
		    uri, sizeof(uri), "ws://127.0.0.1:%d/test", port);
		NUTS_PASS(nng_stream_listener_alloc(&l, uri));
		rv = nng_stream_listener_listen(l);
		if (rv != NNG_EADDRINUSE) {
			break;
		}
		nng_stream_listener_free(l);
	}
	NUTS_PASS(rv);

	NUTS_PASS(nng_stream_dialer_alloc(&d, uri));

	NUTS_PASS(nng_stream_dialer_set_string(
	    d, NNG_OPT_WS_HEADER "NNG-Req", "True"));

	NUTS_PASS(nng_stream_listener_set_string(
	    l, NNG_OPT_WS_HEADER "NNG-Rep", "True"));

	nng_stream_dialer_dial(d, daio);
	nng_stream_listener_accept(l, laio);

	nng_aio_wait(laio);
	nng_aio_wait(daio);

	NUTS_PASS(nng_aio_result(laio));
	NUTS_PASS(nng_aio_result(daio));
	c1 = nng_aio_get_output(laio, 0);
	c2 = nng_aio_get_output(daio, 0);
	NUTS_TRUE(c1 != NULL);
	NUTS_TRUE(c2 != NULL);

	//  Let's compare the peer addresses
	sap1 = nng_stream_self_addr(c1);
	sap2 = nng_stream_peer_addr(c2);
	NUTS_TRUE(sap1->s_family == sap2->s_family);
	NUTS_TRUE(sap1->s_in.sa_addr == sap2->s_in.sa_addr);
	NUTS_TRUE(sap1->s_in.sa_port == sap2->s_in.sa_port);

	sap1 = nng_stream_peer_addr(c1);
	sap2 = nng_stream_self_addr(c2);
	NUTS_TRUE(sap1->s_family == sap2->s_family);
	NUTS_TRUE(sap1->s_in.sa_addr == sap2->s_in.sa_addr);
	NUTS_TRUE(sap1->s_in.sa_port == sap2->s_in.sa_port);

	NUTS_PASS(nng_stream_get_bool(c1, NNG_OPT_TCP_NODELAY, &on));
	NUTS_TRUE(on == true);

	NUTS_PASS(nng_stream_get_bool(c2, NNG_OPT_TCP_KEEPALIVE, &on));

	NUTS_FAIL(
	    nng_stream_get_size(c1, NNG_OPT_TCP_NODELAY, &sz), NNG_EBADTYPE);

	NUTS_FAIL(nng_stream_get_string(
	              c1, NNG_OPT_WS_HEADER "No-Such-Header", &str),
	    NNG_ENOENT);
	NUTS_PASS(
	    nng_stream_get_string(c1, NNG_OPT_WS_HEADER "NNG-Req", &str));
	NUTS_MATCH(str, "True");

	NUTS_PASS(
	    nng_stream_get_string(c2, NNG_OPT_WS_HEADER "NNG-Rep", &str));
	NUTS_MATCH(str, "True");

	NUTS_PASS(nng_stream_get_string(
	    c1, NNG_OPT_WS_HEADER "Sec-WebSocket-Version", &str));
	NUTS_MATCH(str, "13");

	nng_stream_close(c1);
	nng_stream_close(c2);
	nng_stream_stop(c1);
	nng_stream_stop(c2);
	nng_stream_free(c1);
	nng_stream_free(c2);
	nng_stream_listener_stop(l);
	nng_stream_dialer_stop(d);
	nng_aio_free(daio);
	nng_aio_free(laio);
	nng_stream_listener_free(l);
	nng_stream_dialer_free(d);
}

void
test_websocket_text_mode(void)
{
	nng_stream_dialer   *d    = NULL;
	nng_stream_listener *l    = NULL;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_aio             *aio1 = NULL;
	nng_aio             *aio2 = NULL;
	nng_stream          *c1   = NULL;
	nng_stream          *c2   = NULL;
	char                 uri[64];
	char                 txb[25];
	char                 rxb[25];
	bool                 on;
	uint16_t             port;
	nng_iov              iov;
	int                  rv;

	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&aio1, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&aio2, NULL, NULL));
	nng_aio_set_timeout(daio, 5000); // 5 seconds
	nng_aio_set_timeout(laio, 5000);
	nng_aio_set_timeout(aio1, 5000);
	nng_aio_set_timeout(aio2, 5000);

	for (int i = 0; i < 256; i++) {
		port = nuts_next_port();
		(void) snprintf(
		    uri, sizeof(uri), "ws://127.0.0.1:%d/test", port);
		NUTS_PASS(nng_stream_listener_alloc(&l, uri));
		NUTS_PASS(nng_stream_dialer_alloc(&d, uri));

		on = true;
		NUTS_PASS(
		    nng_stream_dialer_set_bool(d, NNG_OPT_WS_SEND_TEXT, on));
		NUTS_PASS(
		    nng_stream_listener_set_bool(l, NNG_OPT_WS_RECV_TEXT, on));

		NUTS_PASS(
		    nng_stream_dialer_get_bool(d, NNG_OPT_WS_SEND_TEXT, &on));
		NUTS_TRUE(on);
		NUTS_PASS(
		    nng_stream_dialer_get_bool(d, NNG_OPT_WS_RECV_TEXT, &on));
		NUTS_TRUE(on == false);

		NUTS_PASS(nng_stream_listener_get_bool(
		    l, NNG_OPT_WS_SEND_TEXT, &on));
		NUTS_TRUE(on == false);
		NUTS_PASS(nng_stream_listener_get_bool(
		    l, NNG_OPT_WS_RECV_TEXT, &on));
		NUTS_TRUE(on);

		on = false;
		NUTS_PASS(
		    nng_stream_dialer_set_bool(d, NNG_OPT_WS_RECV_TEXT, on));
		NUTS_PASS(
		    nng_stream_listener_set_bool(l, NNG_OPT_WS_SEND_TEXT, on));
		NUTS_PASS(nng_stream_listener_get_bool(
		    l, NNG_OPT_WS_SEND_TEXT, &on));
		NUTS_TRUE(on == false);
		NUTS_PASS(
		    nng_stream_dialer_get_bool(d, NNG_OPT_WS_RECV_TEXT, &on));
		NUTS_TRUE(on == false);

		rv = nng_stream_listener_listen(l);
		if (rv != NNG_EADDRINUSE) {
			break;
		}
		nng_stream_listener_free(l);
		nng_stream_dialer_free(d);
	}
	NUTS_PASS(rv);
	nng_stream_dialer_dial(d, daio);
	nng_stream_listener_accept(l, laio);

	nng_aio_wait(laio);
	nng_aio_wait(daio);

	NUTS_PASS(nng_aio_result(laio));
	NUTS_PASS(nng_aio_result(daio));
	c1 = nng_aio_get_output(laio, 0);
	c2 = nng_aio_get_output(daio, 0);
	NUTS_TRUE(c1 != NULL);
	NUTS_TRUE(c2 != NULL);

	NUTS_PASS(nng_stream_get_bool(c1, NNG_OPT_WS_SEND_TEXT, &on));
	NUTS_TRUE(on == false);
	NUTS_PASS(nng_stream_get_bool(c1, NNG_OPT_WS_RECV_TEXT, &on));
	NUTS_TRUE(on);
	NUTS_PASS(nng_stream_listener_set_bool(l, NNG_OPT_WS_RECV_TEXT, on));

	NUTS_PASS(nng_stream_get_bool(c2, NNG_OPT_WS_SEND_TEXT, &on));
	NUTS_TRUE(on);
	NUTS_PASS(nng_stream_get_bool(c2, NNG_OPT_WS_RECV_TEXT, &on));
	NUTS_TRUE(on == false);

	memcpy(txb, "123456789012345678901234", sizeof(txb));
	iov.iov_buf = txb;
	iov.iov_len = sizeof(txb);
	nng_aio_set_iov(aio1, 1, &iov);
	nng_stream_send(c1, aio1);
	iov.iov_buf = rxb;
	iov.iov_len = sizeof(rxb);
	nng_aio_set_iov(aio2, 1, &iov);
	nng_stream_recv(c2, aio2);

	nng_aio_wait(aio1);
	nng_aio_wait(aio2);
	NUTS_PASS(nng_aio_result(aio1));
	NUTS_PASS(nng_aio_result(aio2));
	NUTS_TRUE(memcmp(rxb, txb, sizeof(txb)) == 0);

	memset(rxb, 0, sizeof(rxb));
	memcpy(txb, "987654321098765432109876", sizeof(txb));

	iov.iov_buf = txb;
	iov.iov_len = sizeof(txb);
	nng_aio_set_iov(aio2, 1, &iov);
	nng_stream_send(c2, aio2);
	iov.iov_buf = rxb;
	iov.iov_len = sizeof(rxb);
	nng_aio_set_iov(aio1, 1, &iov);
	nng_stream_recv(c1, aio1);

	nng_aio_wait(aio1);
	nng_aio_wait(aio2);
	NUTS_PASS(nng_aio_result(aio1));
	NUTS_PASS(nng_aio_result(aio2));
	NUTS_TRUE(memcmp(rxb, txb, sizeof(txb)) == 0);

	nng_stream_close(c1);
	nng_stream_free(c1);
	nng_stream_close(c2);
	nng_stream_free(c2);
	nng_aio_free(aio1);
	nng_aio_free(aio2);
	nng_aio_free(daio);
	nng_aio_free(laio);
	nng_stream_listener_free(l);
	nng_stream_dialer_free(d);
}

void
test_websocket_text_rejected(void)
{
	nng_stream_dialer   *d    = NULL;
	nng_stream_listener *l    = NULL;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_aio             *raio = NULL;
	nng_aio             *saio = NULL;
	nng_stream          *c1   = NULL;
	nng_stream          *c2   = NULL;
	char                 uri[64];
	char                 buf[5];
	char                 text[] = "TEXT";
	nng_iov              iov;
	uint16_t             port;
	int                  rv;

	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&raio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&saio, NULL, NULL));
	nng_aio_set_timeout(daio, 5000);
	nng_aio_set_timeout(laio, 5000);
	nng_aio_set_timeout(raio, 5000);
	nng_aio_set_timeout(saio, 5000);

	for (int i = 0; i < 256; i++) {
		port = nuts_next_port();
		(void) snprintf(
		    uri, sizeof(uri), "ws://127.0.0.1:%d/test", port);
		NUTS_PASS(nng_stream_listener_alloc(&l, uri));
		NUTS_PASS(nng_stream_dialer_alloc(&d, uri));
		NUTS_PASS(
		    nng_stream_dialer_set_bool(d, NNG_OPT_WS_SEND_TEXT, true));
		rv = nng_stream_listener_listen(l);
		if (rv != NNG_EADDRINUSE) {
			break;
		}
		nng_stream_listener_free(l);
		nng_stream_dialer_free(d);
	}
	NUTS_PASS(rv);

	nng_stream_dialer_dial(d, daio);
	nng_stream_listener_accept(l, laio);
	nng_aio_wait(laio);
	nng_aio_wait(daio);
	NUTS_PASS(nng_aio_result(laio));
	NUTS_PASS(nng_aio_result(daio));
	c1 = nng_aio_get_output(laio, 0);
	c2 = nng_aio_get_output(daio, 0);
	NUTS_TRUE(c1 != NULL);
	NUTS_TRUE(c2 != NULL);

	// Text receive mode is disabled on the listener, so its pending read
	// must be aborted after the peer sends a text frame.
	iov.iov_buf = buf;
	iov.iov_len = sizeof(buf);
	NUTS_PASS(nng_aio_set_iov(raio, 1, &iov));
	nng_stream_recv(c1, raio);
	iov.iov_buf = text;
	iov.iov_len = sizeof(text);
	NUTS_PASS(nng_aio_set_iov(saio, 1, &iov));
	nng_stream_send(c2, saio);
	nng_aio_wait(raio);
	nng_aio_wait(saio);
	NUTS_FAIL(nng_aio_result(raio), NNG_ECLOSED);
	NUTS_PASS(nng_aio_result(saio));

	nng_stream_close(c1);
	nng_stream_free(c1);
	nng_stream_close(c2);
	nng_stream_free(c2);
	nng_aio_free(saio);
	nng_aio_free(raio);
	nng_aio_free(laio);
	nng_aio_free(daio);
	nng_stream_listener_free(l);
	nng_stream_dialer_free(d);
}

void
test_websocket_frame_limit(void)
{
	nng_stream_listener *l    = NULL;
	nng_stream_dialer   *d    = NULL;
	nng_stream          *c    = NULL;
	nng_stream          *s    = NULL;
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_aio             *raio = NULL;
	nng_aio             *saio = NULL;
	nng_msg             *msg;
	char                 url[64];
	uint16_t             port;
	const size_t         maxframes = 1U << 12;
	int                  rv;

	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&raio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&saio, NULL, NULL));
	nng_aio_set_timeout(daio, 5000);
	nng_aio_set_timeout(laio, 5000);
	nng_aio_set_timeout(raio, 5000);
	nng_aio_set_timeout(saio, 5000);

	for (int i = 0; i < 256; i++) {
		port = nuts_next_port();
		(void) snprintf(
		    url, sizeof(url), "ws://127.0.0.1:%d/test", port);
		NUTS_PASS(nng_stream_listener_alloc(&l, url));
		NUTS_PASS(nng_stream_dialer_alloc(&d, url));
		NUTS_PASS(
		    nng_stream_listener_set_bool(l, NNI_OPT_WS_MSGMODE, true));
		NUTS_PASS(
		    nng_stream_dialer_set_bool(d, NNI_OPT_WS_MSGMODE, true));
		NUTS_PASS(nng_stream_listener_set_size(
		    l, NNG_OPT_WS_SENDMAXFRAME, 1));
		rv = nng_stream_listener_listen(l);
		if (rv != NNG_EADDRINUSE) {
			break;
		}
		nng_stream_listener_free(l);
		nng_stream_dialer_free(d);
	}
	NUTS_PASS(rv);

	nng_stream_listener_accept(l, laio);
	nng_stream_dialer_dial(d, daio);
	nng_aio_wait(laio);
	nng_aio_wait(daio);
	NUTS_PASS(nng_aio_result(laio));
	NUTS_PASS(nng_aio_result(daio));
	s = nng_aio_get_output(laio, 0);
	c = nng_aio_get_output(daio, 0);

	// Two messages at the limit must be accepted.  Receiving the first
	// one verifies that the accounting is reset before receiving the next.
	for (int i = 0; i < 2; i++) {
		NUTS_PASS(nng_msg_alloc(&msg, maxframes));
		memset(nng_msg_body(msg), 'A' + i, maxframes);
		nng_aio_set_msg(saio, msg);
		nng_stream_recv(c, raio);
		nng_stream_send(s, saio);
		nng_aio_wait(saio);
		nng_aio_wait(raio);
		NUTS_PASS(nng_aio_result(saio));
		NUTS_PASS(nng_aio_result(raio));
		msg = nng_aio_get_msg(raio);
		NUTS_TRUE(nng_msg_len(msg) == maxframes);
		nng_aio_set_msg(raio, NULL);
		nng_msg_free(msg);
	}

	// One more fragment than the limit must close the receiver.
	NUTS_PASS(nng_msg_alloc(&msg, maxframes + 1));
	memset(nng_msg_body(msg), 'X', maxframes + 1);
	nng_aio_set_msg(saio, msg);
	nng_stream_recv(c, raio);
	nng_stream_send(s, saio);
	nng_aio_wait(raio);
	NUTS_FAIL(nng_aio_result(raio), NNG_ECLOSED);
	nng_aio_wait(saio);
	NUTS_TRUE((nng_aio_result(saio) == NNG_OK) ||
	    (nng_aio_result(saio) == NNG_ECLOSED));
	if ((msg = nng_aio_get_msg(saio)) != NULL) {
		nng_aio_set_msg(saio, NULL);
		nng_msg_free(msg);
	}

	nng_stream_close(c);
	nng_stream_free(c);
	nng_stream_close(s);
	nng_stream_free(s);
	nng_aio_free(saio);
	nng_aio_free(raio);
	nng_aio_free(laio);
	nng_aio_free(daio);
	nng_stream_listener_free(l);
	nng_stream_dialer_free(d);
}

typedef struct recv_state {
	nng_stream  *c;
	int          total;
	int          xfr;
	nng_mtx     *lock;
	nng_cv      *cv;
	nng_aio     *aio;
	nng_err      err;
	bool         done;
	uint8_t     *send_buf;
	uint8_t     *buf;
	nni_sha1_ctx sum;
} recv_state;

static void
frag_recv_cb(void *arg)
{
	recv_state *s = arg;

	if ((s->err = nng_aio_result(s->aio)) == NNG_OK) {
		int len   = (int) nng_aio_count(s->aio);
		int resid = s->total - s->xfr;

		nni_sha1_update(&s->sum, s->buf, (size_t) len);
		s->buf += len;
		s->xfr += len;
		resid -= len;

		if (resid > 0) {
			nng_iov iov;
			iov.iov_buf = s->buf;
			iov.iov_len = resid > 1024 ? 1024 : resid;
			nng_aio_set_iov(s->aio, 1, &iov);

			nng_aio_set_timeout(s->aio, 2000);
			nng_stream_recv(s->c, s->aio);
			return;
		}
	}

	nng_mtx_lock(s->lock);
	s->done = true;
	nng_cv_wake(s->cv);
	nng_mtx_unlock(s->lock);
}

// This case tests some edges where receive and transmit fragmentation
// don't align.  See bug 986.
void
test_websocket_fragmentation(void)
{
	nng_stream_listener *l = NULL;
	nng_stream_dialer   *d = NULL;
	nng_stream          *c = NULL;
	uint16_t             port;
	char                 url[64];
	nng_aio             *daio = NULL;
	nng_aio             *laio = NULL;
	nng_aio             *caio = NULL;
	int                  resid;
	recv_state           state;
	uint8_t              sum1[20];
	uint8_t              sum2[20];
	uint8_t             *recv_buf;
	uint8_t             *send_buf;
	uint8_t             *buf;
	nng_iov              iov;
	int                  rv;

	memset(&state, 0, sizeof(state));
	state.total = 200000; // total to send
	state.xfr   = 0;
	state.err   = NNG_OK;
	NUTS_TRUE((recv_buf = nng_alloc(state.total)) != NULL);
	NUTS_TRUE((send_buf = nng_alloc(state.total)) != NULL);
	NUTS_PASS(nng_mtx_alloc(&state.lock));
	NUTS_PASS(nng_cv_alloc(&state.cv, state.lock));
	NUTS_PASS(nng_aio_alloc(&state.aio, frag_recv_cb, &state));
	nng_aio_set_timeout(state.aio, 2000);
	state.buf = recv_buf;

	// Random fill the send buffer.
	for (int i = 0; i < state.total; i++) {
		send_buf[i] = nng_random() % 0xff;
	}

	nni_sha1(send_buf, state.total, sum1);
	nni_sha1_init(&state.sum);

	NUTS_PASS(nng_aio_alloc(&daio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&laio, NULL, NULL));
	NUTS_PASS(nng_aio_alloc(&caio, NULL, NULL));

	for (int i = 0; i < 256; i++) {
		port = nuts_next_port();
		(void) snprintf(url, sizeof(url), "ws://127.0.0.1:%u", port);
		NUTS_PASS(nng_stream_listener_alloc(&l, url));
		NUTS_PASS(nng_stream_listener_set_bool(
		    l, NNG_OPT_TCP_NODELAY, true));
		NUTS_PASS(nng_stream_listener_set_size(
		    l, NNG_OPT_WS_SENDMAXFRAME, 1000000));
		rv = nng_stream_listener_listen(l);
		if (rv != NNG_EADDRINUSE) {
			break;
		}
		nng_stream_listener_free(l);
	}
	NUTS_PASS(rv);

	NUTS_PASS(nng_stream_dialer_alloc(&d, url));
	nng_aio_set_timeout(laio, 2000);
	nng_aio_set_timeout(daio, 2000);

	nng_stream_listener_accept(l, laio);
	nng_stream_dialer_dial(d, daio);

	nng_aio_wait(laio);
	nng_aio_wait(daio);

	NUTS_PASS(nng_aio_result(laio));
	NUTS_PASS(nng_aio_result(daio));
	state.c = nng_aio_get_output(daio, 0);
	c       = nng_aio_get_output(laio, 0);

	// start the receiver
	iov.iov_buf = state.buf;
	iov.iov_len = 1024;
	nng_aio_set_iov(state.aio, 1, &iov);
	nng_stream_recv(state.c, state.aio);

	buf   = send_buf;
	resid = state.total;
	while (resid > 0) {
		int len     = resid < 9500 ? resid : 9500;
		iov.iov_len = len;
		iov.iov_buf = buf;

		NUTS_PASS(nng_aio_set_iov(caio, 1, &iov));
		nng_stream_send(c, caio);
		nng_aio_wait(caio);
		NUTS_PASS(nng_aio_result(caio));
		NUTS_TRUE(nng_aio_count(caio) > 0);
		len = (int) nng_aio_count(caio);

		resid -= len;
		buf += len;
	}

	nng_mtx_lock(state.lock);
	while (!state.done) {
		nng_cv_wait(state.cv);
	}
	nng_mtx_unlock(state.lock);

	NUTS_PASS(state.err);
	NUTS_TRUE(state.xfr == state.total);

	nni_sha1_final(&state.sum, sum2);
	NUTS_TRUE(memcmp(recv_buf, send_buf, state.total) == 0);
	NUTS_TRUE(memcmp(sum1, sum2, 20) == 0);

	nng_aio_free(caio);
	nng_stream_close(c);
	nng_stream_stop(c);
	nng_stream_free(c);

	nng_aio_free(state.aio);
	nng_stream_free(state.c);
	nng_cv_free(state.cv);
	nng_mtx_free(state.lock);

	nng_stream_dialer_stop(d);
	nng_stream_listener_stop(l);
	nng_free(send_buf, state.total);
	nng_free(recv_buf, state.total);
	nng_aio_free(daio);
	nng_aio_free(laio);
	nng_stream_dialer_free(d);
	nng_stream_listener_free(l);
}

typedef struct {
	nng_stream   ops;
	nng_sockaddr addr;
	nng_aio     *pending;
	unsigned     sends;
	unsigned     cancels;
	unsigned     closes;
	unsigned     frees;
} test_pending_stream;

static void
test_pending_cancel(nng_aio *aio, void *arg, nng_err rv)
{
	test_pending_stream *stream = arg;

	stream->pending = NULL;
	stream->cancels++;
	nni_aio_finish_error(aio, rv);
}

static void
test_pending_send(void *arg, nng_aio *aio)
{
	test_pending_stream *stream = arg;

	// No transport completion is possible until the test cancels it.
	nni_aio_reset(aio);
	if (nni_aio_start(aio, test_pending_cancel, stream)) {
		stream->pending = aio;
		stream->sends++;
	}
}

static void
test_pending_close(void *arg)
{
	test_pending_stream *stream = arg;

	stream->closes++;
}

static void
test_pending_free(void *arg)
{
	test_pending_stream *stream = arg;

	stream->frees++;
}

static void
test_pending_stop(void *arg)
{
	test_pending_stream *stream = arg;

	nng_aio_stop(stream->pending);
}

static void
test_pending_recv(void *arg, nng_aio *aio)
{
	NNI_ARG_UNUSED(arg);
	nni_aio_finish_error(aio, NNG_ENOTSUP);
}

static const nng_sockaddr *
test_pending_addr(void *arg)
{
	test_pending_stream *stream = arg;

	return (&stream->addr);
}

static void
test_pending_init(test_pending_stream *transport)
{
	transport->ops.s_send      = test_pending_send;
	transport->ops.s_close     = test_pending_close;
	transport->ops.s_free      = test_pending_free;
	transport->ops.s_stop      = test_pending_stop;
	transport->ops.s_recv      = test_pending_recv;
	transport->ops.s_self_addr = test_pending_addr;
	transport->ops.s_peer_addr = test_pending_addr;
}

static void
test_websocket_listener_pending_cleanup(void)
{
	test_pending_stream  transport = { 0 };
	nng_stream_listener *listener;

	test_pending_init(&transport);
	NUTS_PASS(nng_stream_listener_alloc(&listener, "ws://127.0.0.1:0"));
	NUTS_PASS(nni_ws_test_listener_queue(
	    listener, &transport.ops, false, NULL, NULL));
	nng_stream_listener_close(listener);
	// Closing twice must not reap twice.
	nng_stream_listener_close(listener);
	nng_stream_listener_free(listener);
	nni_reap_sys_drain();
	// Closing a stream is idempotent; physical-write failure may close it
	// again, but listener-owned destruction must happen exactly once.
	NUTS_TRUE(transport.closes >= 1);
	NUTS_TRUE(transport.frees == 1);
}

typedef struct {
	nng_stream_listener *listener;
	nng_mtx             *mtx;
	nng_cv              *cv;
	bool                 waiting;
	bool                 stopped;
} test_listener_stop;

static void
test_listener_waiting(void *arg)
{
	test_listener_stop *state = arg;
	nng_mtx_lock(state->mtx);
	state->waiting = true;
	nng_cv_wake(state->cv);
	nng_mtx_unlock(state->mtx);
}

static void
test_listener_stop_run(void *arg)
{
	test_listener_stop *state = arg;
	nng_stream_listener_stop(state->listener);
	nng_mtx_lock(state->mtx);
	state->stopped = true;
	nng_cv_wake(state->cv);
	nng_mtx_unlock(state->mtx);
}

static void
test_websocket_listener_reply_cleanup(nng_err result)
{
	test_pending_stream transport = { 0 };
	test_listener_stop  state     = { 0 };
	nng_aio            *waiting, *reply;
	nng_thread         *thread;
	nng_time            until;

	test_pending_init(&transport);
	NUTS_PASS(nng_mtx_alloc(&state.mtx));
	NUTS_PASS(nng_cv_alloc(&state.cv, state.mtx));
	NUTS_PASS(nng_aio_alloc(&waiting, test_listener_waiting, &state));
	NUTS_PASS(
	    nng_stream_listener_alloc(&state.listener, "ws://127.0.0.1:0"));
	NUTS_PASS(nni_ws_test_listener_queue(
	    state.listener, &transport.ops, true, waiting, &reply));
	// Leave the upgrade response active while shutdown begins. The
	// readiness callback proves stop reached its reply-queue wait.
	NUTS_PASS(nng_thread_create(&thread, test_listener_stop_run, &state));
	nng_mtx_lock(state.mtx);
	until = nng_clock() + 5000;
	while (!state.waiting && nng_cv_until(state.cv, until) == NNG_OK) { }
	NUTS_TRUE(state.waiting);
	NUTS_TRUE(!state.stopped);
	nng_mtx_unlock(state.mtx);
	nni_aio_finish(reply, result, 0);
	// Do not access reply again: its callback can reap the WebSocket.
	nng_mtx_lock(state.mtx);
	until = nng_clock() + 5000;
	while (!state.stopped && nng_cv_until(state.cv, until) == NNG_OK) { }
	NUTS_TRUE(state.stopped);
	nng_mtx_unlock(state.mtx);
	// A missing callback wake must fail the test, not hang cleanup.
	nni_ws_test_listener_wake(state.listener);
	nng_thread_destroy(thread);
	nng_stream_listener_free(state.listener);
	nni_reap_sys_drain();
	NUTS_TRUE(transport.frees == 1);
	nng_aio_free(waiting);
	nng_cv_free(state.cv);
	nng_mtx_free(state.mtx);
}

static void
test_websocket_listener_reply_success(void)
{
	test_websocket_listener_reply_cleanup(NNG_OK);
}

typedef struct {
	nng_stream_dialer *dialer;
	nng_mtx           *mtx;
	nng_cv            *cv;
	bool               waiting;
	bool               stopped;
} test_dialer_stop;

static void
test_dialer_waiting(void *arg)
{
	test_dialer_stop *state = arg;
	nng_mtx_lock(state->mtx);
	state->waiting = true;
	nng_cv_wake(state->cv);
	nng_mtx_unlock(state->mtx);
}

static void
test_dialer_stop_run(void *arg)
{
	test_dialer_stop *state = arg;
	nng_stream_dialer_stop(state->dialer);
	nng_mtx_lock(state->mtx);
	state->stopped = true;
	nng_cv_wake(state->cv);
	nng_mtx_unlock(state->mtx);
}

static void
test_websocket_dialer_cleanup(unsigned count)
{
	test_dialer_stop state = { 0 };
	nng_stream      *streams[2];
	nng_aio         *waiting;
	nng_thread      *thread;
	nng_time         until;

	NUTS_PASS(nng_mtx_alloc(&state.mtx));
	NUTS_PASS(nng_cv_alloc(&state.cv, state.mtx));
	NUTS_PASS(nng_aio_alloc(&waiting, test_dialer_waiting, &state));
	NUTS_PASS(nng_stream_dialer_alloc(&state.dialer, "ws://127.0.0.1:80"));
	for (unsigned i = 0; i < count; i++) {
		NUTS_PASS(nni_ws_test_dialer_queue(
		    state.dialer, &streams[i], waiting));
	}
	NUTS_PASS(nng_thread_create(&thread, test_dialer_stop_run, &state));
	nng_mtx_lock(state.mtx);
	until = nng_clock() + 5000;
	while (!state.waiting && nng_cv_until(state.cv, until) == NNG_OK) { }
	NUTS_TRUE(state.waiting);
	NUTS_TRUE(!state.stopped);
	nng_mtx_unlock(state.mtx);

	for (unsigned i = 0; i < count; i++) {
		nng_stream_free(streams[i]);
		nni_reap_sys_drain();
		if (i + 1 < count) {
			nng_mtx_lock(state.mtx);
			NUTS_TRUE(!state.stopped);
			nng_mtx_unlock(state.mtx);
		}
	}
	nng_mtx_lock(state.mtx);
	until = nng_clock() + 5000;
	while (!state.stopped && nng_cv_until(state.cv, until) == NNG_OK) { }
	NUTS_TRUE(state.stopped);
	nng_mtx_unlock(state.mtx);
	// A missing wake must fail the test without hanging cleanup.
	nni_ws_test_dialer_wake(state.dialer);
	nng_thread_destroy(thread);
	nng_stream_dialer_free(state.dialer);
	nng_aio_free(waiting);
	nng_cv_free(state.cv);
	nng_mtx_free(state.mtx);
}

static void
test_websocket_dialer_pending_cleanup(void)
{
	test_websocket_dialer_cleanup(1);
}

static void
test_websocket_dialer_multiple_pending_cleanup(void)
{
	test_websocket_dialer_cleanup(2);
}

static void
test_websocket_listener_reply_error(void)
{
	test_websocket_listener_reply_cleanup(NNG_ECONNRESET);
}

static void
test_websocket_listener_close_accept(void)
{
	nng_stream_listener *listener;
	nng_aio             *accept;

	NUTS_PASS(nng_aio_alloc(&accept, NULL, NULL));
	nng_aio_set_timeout(accept, 5000);
	NUTS_PASS(nng_stream_listener_alloc(&listener, "ws://127.0.0.1:0"));
	NUTS_PASS(nng_stream_listener_listen(listener));
	nng_stream_listener_accept(listener, accept);
	nng_stream_listener_close(listener);
	nng_aio_wait(accept);
	NUTS_FAIL(nng_aio_result(accept), NNG_ECLOSED);
	nng_stream_listener_accept(listener, accept);
	nng_aio_wait(accept);
	NUTS_FAIL(nng_aio_result(accept), NNG_ECLOSED);
	nng_stream_listener_free(listener);
	nng_aio_free(accept);
}

static void
test_websocket_listener_unaccepted(void)
{
	nng_stream_listener *listener;
	nng_stream_dialer   *dialer;
	nng_aio             *dial;
	char                 url[128];
	int                  port;
	nni_atomic_int       freed;

	nni_atomic_init(&freed);
	NUTS_PASS(nng_stream_listener_alloc(&listener, "ws://127.0.0.1:0"));
	nni_ws_test_listener_free_count(listener, &freed);
	NUTS_PASS(nng_stream_listener_listen(listener));
	NUTS_PASS(
	    nng_stream_listener_get_int(listener, NNG_OPT_BOUND_PORT, &port));
	(void) snprintf(url, sizeof(url), "ws://127.0.0.1:%d", port);
	NUTS_PASS(nng_stream_dialer_alloc(&dialer, url));
	NUTS_PASS(nng_aio_alloc(&dial, NULL, NULL));
	nng_aio_set_timeout(dial, 5000);
	// Complete a real HTTP upgrade without ever accepting its server end.
	nng_stream_dialer_dial(dialer, dial);
	nng_aio_wait(dial);
	NUTS_PASS(nng_aio_result(dial));
	// The dial can complete before the server's response callback queues
	// its WebSocket. Ensure we exercise pending-list cleanup, not merely
	// rejection of a late response after listener closure.
	nng_time until = nng_clock() + 5000;
	while (!nni_ws_test_listener_has_pending(listener) &&
	    nng_clock() < until) {
		nng_msleep(1);
	}
	NUTS_TRUE(nni_ws_test_listener_has_pending(listener));
	NUTS_TRUE(nni_atomic_get(&freed) == 0);
	nng_stream_listener_free(listener);
	nni_reap_sys_drain();
	NUTS_TRUE(nni_atomic_get(&freed) == 1);
	if (nng_aio_result(dial) == NNG_OK) {
		nng_stream_free(nng_aio_get_output(dial, 0));
	}
	nng_stream_dialer_free(dialer);
	nng_aio_free(dial);
	nni_reap_sys_drain();
}

static void
test_websocket_send_cancel_cleanup(void)
{
	test_pending_stream transport = { 0 };
	nng_stream         *sender;
	nng_aio            *send;
	uint8_t             buf[256] = { 0 };
	nng_iov             iov = { .iov_buf = buf, .iov_len = sizeof(buf) };

	test_pending_init(&transport);
	NUTS_PASS(nni_ws_test_stream_alloc(&sender, &transport.ops));
	NUTS_PASS(nng_aio_alloc(&send, NULL, NULL));
	NUTS_PASS(nng_aio_set_iov(send, 1, &iov));
	nng_stream_send(sender, send);
	NUTS_TRUE(transport.pending != NULL);
	NUTS_TRUE(transport.sends == 1);
	NUTS_TRUE(nng_aio_busy(send));
	nng_aio_cancel(send);
	nng_aio_wait(send);
	NUTS_FAIL(nng_aio_result(send), NNG_ECANCELED);
	NUTS_TRUE(transport.pending == NULL);
	NUTS_TRUE(transport.cancels == 1);

	// The failed physical write must release its allocated frame exactly
	// once, including when the WebSocket is subsequently stopped and
	// freed.
	nng_stream_stop(sender);
	nng_stream_free(sender);
	// Keep the stack transport alive until deferred destruction finishes.
	nni_reap_sys_drain();
	NUTS_TRUE(transport.closes == 1);
	NUTS_TRUE(transport.frees == 1);
	nng_aio_free(send);
}

typedef struct {
	nng_mtx *mtx;
	nng_cv  *cv;
	int      finishes;
	bool     paused;
} dial_reply_cancel;

static void
dial_reply_cancel_done(void *arg)
{
	dial_reply_cancel *state = arg;

	nng_mtx_lock(state->mtx);
	state->finishes++;
	nng_cv_wake(state->cv);
	nng_mtx_unlock(state->mtx);
}

static void
dial_reply_cancel_paused(void *arg)
{
	dial_reply_cancel *state = arg;

	nng_mtx_lock(state->mtx);
	state->paused = true;
	nng_cv_wake(state->cv);
	nng_mtx_unlock(state->mtx);
}

static void
test_websocket_dialer_reply_cancel_once(void)
{
	nng_stream_listener *listener;
	nng_stream_dialer   *dialer;
	nng_aio             *dial, *wait;
	dial_reply_cancel    state = { 0 };
	char                 url[128];
	int                  port;
	nng_time             until;

	NUTS_PASS(nng_mtx_alloc(&state.mtx));
	NUTS_PASS(nng_cv_alloc(&state.cv, state.mtx));
	NUTS_PASS(nng_stream_listener_alloc(&listener, "ws://127.0.0.1:0"));
	NUTS_PASS(nng_stream_listener_listen(listener));
	NUTS_PASS(
	    nng_stream_listener_get_int(listener, NNG_OPT_BOUND_PORT, &port));
	(void) snprintf(url, sizeof(url), "ws://127.0.0.1:%d", port);

	NUTS_PASS(nng_stream_dialer_alloc(&dialer, url));
	NUTS_PASS(nng_aio_alloc(&dial, dial_reply_cancel_done, &state));
	NUTS_PASS(nng_aio_alloc(&wait, dial_reply_cancel_paused, &state));
	nng_aio_set_timeout(wait, 5000);
	nni_ws_test_dialer_http_pause(dialer, wait);
	nng_stream_dialer_dial(dialer, dial);

	// Wait for the dialer to accept the upgrade reply and pause right
	// before it hands the stream back to the user.
	nng_mtx_lock(state.mtx);
	until = nng_clock() + 5000;
	while (!state.paused && nng_cv_until(state.cv, until) == NNG_OK) { }
	NUTS_TRUE(state.paused);
	nng_mtx_unlock(state.mtx);

	// Canceling here used to race the reply callback and finish the
	// dial aio twice.
	nng_aio_cancel(dial);
	nng_aio_wait(dial);
	NUTS_FAIL(nng_aio_result(dial), NNG_ECANCELED);

	nni_ws_test_dialer_http_resume(dialer);
	nng_stream_dialer_stop(dialer);
	nng_aio_wait(dial);
	nni_reap_sys_drain();

	nng_mtx_lock(state.mtx);
	NUTS_TRUE(state.finishes == 1);
	nng_mtx_unlock(state.mtx);

	nng_aio_free(dial);
	nng_aio_free(wait);
	nng_stream_dialer_free(dialer);
	nng_stream_listener_free(listener);
	nni_reap_sys_drain();
	nng_cv_free(state.cv);
	nng_mtx_free(state.mtx);
}

NUTS_TESTS = {
	{ "websocket stream wildcard", test_websocket_wildcard },
	{ "websocket conn properties", test_websocket_conn_props },
	{ "websocket fragmentation", test_websocket_fragmentation },
	{ "websocket text mode", test_websocket_text_mode },
	{ "websocket text rejected", test_websocket_text_rejected },
	{ "websocket frame limit", test_websocket_frame_limit },
	{ "websocket send cancel cleanup",
	    test_websocket_send_cancel_cleanup },
	{ "websocket listener pending cleanup",
	    test_websocket_listener_pending_cleanup },
	{ "websocket listener reply after close",
	    test_websocket_listener_reply_success },
	{ "websocket listener failed reply wake",
	    test_websocket_listener_reply_error },
	{ "websocket dialer pending cleanup",
	    test_websocket_dialer_pending_cleanup },
	{ "websocket dialer multiple pending cleanup",
	    test_websocket_dialer_multiple_pending_cleanup },
	{ "websocket listener close accept",
	    test_websocket_listener_close_accept },
	{ "websocket listener unaccepted upgrade",
	    test_websocket_listener_unaccepted },
	{ "websocket dialer reply cancel once",
	    test_websocket_dialer_reply_cancel_once },
	{ NULL, NULL },
};
