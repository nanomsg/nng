//
// Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

// nngbench - local throughput benchmark across protocols and transports.
//
// For every combination of protocol, transport and message size, this
// connects a pair (or a fan-out) of sockets inside one process, drives
// traffic for a fixed duration, and reports delivered messages per
// second, payload bandwidth and, for lossy protocols, the fraction of
// messages dropped.  It also validates delivery: lossless protocols must
// deliver every message, and no protocol may reorder or duplicate
// messages from a single sender.  The exit status is non-zero if any
// validation fails.
//
// It only uses the public API, so the same source can be built against
// different versions of the library to compare them:
//
//   nngbench --csv before.csv          (built against the old library)
//   nngbench --csv after.csv           (built against the new library)
//   nngbench --compare before.csv after.csv
//
// One-way patterns (pair0, pair1, pushpull, pubsub, bus): a sender
// thread sends as fast as the socket accepts messages; receiver threads
// count what arrives.  Each message carries a 64-bit sequence number in
// its first 8 bytes, so the minimum message size is 8.
//
// rawtcp is a baseline that does not use nng at all: plain TCP sockets
// with the same framing as nng's TCP transport (8-byte length header),
// one send() per message with TCP_NODELAY, and a receiver that reads in
// large chunks.  It shows what the operating system can do for the same
// message pattern, and so how much nng adds on top.  tcp transport only.
// rawtcp-nagle is the same with Nagle's algorithm left on (no
// TCP_NODELAY); compare with --tcp-nodelay off for nng.
//
// Round-trip patterns (reqrep, survey): --depth client contexts each run
// request/reply transactions back to back; the reported rate is
// completed transactions per second.
//
// --onset finds, for each one-way case, the highest offered rate that
// is delivered in full (within --loss-threshold): for lossy protocols
// that is where message loss starts, for lossless ones it is the highest
// rate the path sustains.  It doubles the rate from 1000 msg/s until a
// probe falls short, then bisects to within 5%.  Each probe runs for
// --duration.

// For CPU affinity (sched_setaffinity, cpu_set_t) on Linux.
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <nng/nng.h>
#include <nng/supplemental/util/options.h>
#include <nng/supplemental/util/platform.h>

#ifdef NNG_HAVE_PAIR0
#include <nng/protocol/pair0/pair.h>
#endif
#ifdef NNG_HAVE_PAIR1
#include <nng/protocol/pair1/pair.h>
#endif
#if defined(NNG_HAVE_PUSH0) || defined(NNG_HAVE_PULL0)
#include <nng/protocol/pipeline0/pull.h>
#include <nng/protocol/pipeline0/push.h>
#endif
#if defined(NNG_HAVE_PUB0) || defined(NNG_HAVE_SUB0)
#include <nng/protocol/pubsub0/pub.h>
#include <nng/protocol/pubsub0/sub.h>
#endif
#ifdef NNG_HAVE_BUS0
#include <nng/protocol/bus0/bus.h>
#endif
#if defined(NNG_HAVE_REQ0) || defined(NNG_HAVE_REP0)
#include <nng/protocol/reqrep0/rep.h>
#include <nng/protocol/reqrep0/req.h>
#endif
#if defined(NNG_HAVE_SURVEYOR0) || defined(NNG_HAVE_RESPONDENT0)
#include <nng/protocol/survey0/respond.h>
#include <nng/protocol/survey0/survey.h>
#endif

// Option names, in case the protocol headers above were not included
// because the protocol is disabled in this build.
#ifndef NNG_OPT_SUB_SUBSCRIBE
#define NNG_OPT_SUB_SUBSCRIBE "sub:subscribe"
#endif
#ifndef NNG_OPT_REQ_RESENDTIME
#define NNG_OPT_REQ_RESENDTIME "req:resend-time"
#endif
#ifndef NNG_OPT_SURVEYOR_SURVEYTIME
#define NNG_OPT_SURVEYOR_SURVEYTIME "surveyor:survey-time"
#endif

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
// winsock2.h must precede windows.h
#include <process.h>
#include <windows.h>
typedef SOCKET raw_sock;
#define RAW_BAD_SOCK INVALID_SOCKET
#define raw_close closesocket
#define bench_getpid() ((int) _getpid())
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
typedef int raw_sock;
#define RAW_BAD_SOCK (-1)
#define raw_close close
#define bench_getpid() ((int) getpid())
#endif
#if defined(__linux__)
#include <sched.h>
#endif

// Monotonic time in nanoseconds.  nng_clock() only has millisecond
// resolution, which is too coarse for pacing and round-trip timing.
static uint64_t
now_ns(void)
{
#if defined(_WIN32)
	static LARGE_INTEGER freq;
	LARGE_INTEGER        c;
	if (freq.QuadPart == 0) {
		QueryPerformanceFrequency(&freq);
	}
	QueryPerformanceCounter(&c);
	return (
	    (uint64_t) ((double) c.QuadPart * 1e9 / (double) freq.QuadPart));
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((uint64_t) ts.tv_sec * 1000000000u + (uint64_t) ts.tv_nsec);
#endif
}

#define MS_NS 1000000u

#define WARMUP_SEQ UINT64_MAX
#define MIN_MSG_SIZE 8
#define MAX_PEERS 64
#define MAX_DEPTH 256
#define MAX_LIST 32

typedef enum {
	PAT_ONEWAY,
	PAT_ROUNDTRIP,
} pattern;

// Raw TCP baselines.
#define RAW_NODELAY 1 // TCP_NODELAY set, as nng does by default
#define RAW_NAGLE 2   // Nagle's algorithm left on

typedef struct {
	const char *name;
	pattern     pat;
	bool        lossy;     // protocol may drop messages by design
	bool        fanout;    // every receiver gets every message
	bool        multipeer; // supports --peers > 1
	int (*open_tx)(nng_socket *);
	int (*open_rx)(nng_socket *);
	bool subscribe; // receivers must subscribe (SUB)
	bool survey;    // round trip uses surveyor semantics
	int  raw;       // plain TCP baseline (RAW_*), not an nng protocol
} proto_desc;

static const proto_desc protos[] = {
	{ "rawtcp", PAT_ONEWAY, false, false, false, NULL, NULL, false, false,
	    RAW_NODELAY },
	{ "rawtcp-nagle", PAT_ONEWAY, false, false, false, NULL, NULL, false,
	    false, RAW_NAGLE },
#ifdef NNG_HAVE_PAIR0
	{ "pair0", PAT_ONEWAY, false, false, false, nng_pair0_open,
	    nng_pair0_open, false, false, false },
#endif
#ifdef NNG_HAVE_PAIR1
	{ "pair1", PAT_ONEWAY, false, false, false, nng_pair1_open,
	    nng_pair1_open, false, false, false },
#endif
#if defined(NNG_HAVE_PUSH0) && defined(NNG_HAVE_PULL0)
	{ "pushpull", PAT_ONEWAY, false, false, true, nng_push0_open,
	    nng_pull0_open, false, false, false },
#endif
#if defined(NNG_HAVE_PUB0) && defined(NNG_HAVE_SUB0)
	{ "pubsub", PAT_ONEWAY, true, true, true, nng_pub0_open, nng_sub0_open,
	    true, false, false },
#endif
#ifdef NNG_HAVE_BUS0
	{ "bus", PAT_ONEWAY, true, true, true, nng_bus0_open, nng_bus0_open,
	    false, false, false },
#endif
#if defined(NNG_HAVE_REQ0) && defined(NNG_HAVE_REP0)
	{ "reqrep", PAT_ROUNDTRIP, false, false, false, nng_req0_open,
	    nng_rep0_open, false, false, false },
#endif
#if defined(NNG_HAVE_SURVEYOR0) && defined(NNG_HAVE_RESPONDENT0)
	{ "survey", PAT_ROUNDTRIP, false, false, false, nng_surveyor0_open,
	    nng_respondent0_open, false, true, false },
#endif
};
#define NPROTOS (sizeof(protos) / sizeof(protos[0]))

static const char *all_transports[] = { "inproc", "ipc", "tcp", "ws" };
#define NTRANSPORTS (sizeof(all_transports) / sizeof(all_transports[0]))

// Configuration
static nng_duration cfg_duration = 1000;
static int          cfg_peers    = 1;
static int          cfg_depth    = 1;
static int          cfg_sndbuf   = 0; // 0 = library default
static int          cfg_rcvbuf   = 0;
static const char  *cfg_label    = "";
static bool         cfg_quiet    = false;
static bool         cfg_onset    = false;
static double       cfg_loss_thr = 0.1;  // percent, for --onset
static const char  *cfg_cpus     = NULL; // CPU list for --cpus
static int          cfg_nodelay  = -1;   // --tcp-nodelay: -1 = default

typedef struct {
	const char *proto;
	const char *transport;
	size_t      size;
	int         peers;
	int         depth;
	int         rate; // offered msg/s limit (one-way), 0 = unlimited
	double      seconds;
	uint64_t    sent;
	uint64_t    received;
	double      send_rate; // msg/s offered by the sender (one-way)
	double      recv_rate; // msg/s delivered (or transactions/s)
	double      mbps;      // payload MB/s delivered, one direction
	double      loss_pct;
	uint64_t    reordered;
	uint64_t    errors;
	double      rtt_us;     // mean round trip (round-trip patterns)
	double      onset;      // --onset: highest lossless rate found, msg/s
	double      first_loss; // --onset: lowest rate that fell short
	int         probes;     // --onset: number of probe runs
	const char *status;     // OK, FAIL, SKIP
	char        note[96];
} result;

static void
die(const char *fmt, ...)
{
	va_list ap;
	fprintf(stderr, "nngbench: ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, "\n");
	exit(2);
}

static void
put64(uint8_t *b, uint64_t v)
{
	for (int i = 0; i < 8; i++) {
		b[i] = (uint8_t) (v >> (56 - 8 * i));
	}
}

static uint64_t
get64(const uint8_t *b)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++) {
		v = (v << 8) | b[i];
	}
	return (v);
}

static int
make_msg(nng_msg **mp, size_t size, uint64_t seq)
{
	int rv;
	if ((rv = nng_msg_alloc(mp, size)) != 0) {
		return (rv);
	}
	memset(nng_msg_body(*mp), 0x5a, size);
	put64(nng_msg_body(*mp), seq);
	return (0);
}

// ---------------------------------------------------------------------
// Connection setup

static unsigned url_counter;

// Listen on a fresh address for the given transport.  On success, *url
// receives an address a dialer can use.  Returns NNG_ENOTSUP if the
// transport is not compiled in.
static int
listen_any(nng_socket s, const char *transport, char *url, size_t urlsz)
{
	nng_listener l;
	int          rv;
	int          port;
	unsigned     n = ++url_counter;

	if (strcmp(transport, "inproc") == 0) {
		snprintf(
		    url, urlsz, "inproc://nngbench-%d-%u", bench_getpid(), n);
	} else if (strcmp(transport, "ipc") == 0) {
#ifdef _WIN32
		snprintf(
		    url, urlsz, "ipc://nngbench-%d-%u", bench_getpid(), n);
#else
		snprintf(url, urlsz, "ipc:///tmp/nngbench-%d-%u",
		    bench_getpid(), n);
#endif
	} else if (strcmp(transport, "tcp") == 0) {
		snprintf(url, urlsz, "tcp://127.0.0.1:0");
	} else if (strcmp(transport, "ws") == 0) {
		snprintf(url, urlsz, "ws://127.0.0.1:0/nngbench");
	} else {
		return (NNG_ENOTSUP);
	}

	if ((rv = nng_listener_create(&l, s, url)) != 0) {
		return (rv);
	}
	if (cfg_nodelay >= 0 &&
	    (strcmp(transport, "tcp") == 0 || strcmp(transport, "ws") == 0)) {
		(void) nng_listener_set_bool(
		    l, NNG_OPT_TCP_NODELAY, cfg_nodelay != 0);
	}
	if ((rv = nng_listener_start(l, 0)) != 0) {
		nng_listener_close(l);
		return (rv);
	}
	if (strcmp(transport, "tcp") == 0 || strcmp(transport, "ws") == 0) {
		if ((rv = nng_listener_get_int(
		         l, NNG_OPT_TCP_BOUND_PORT, &port)) != 0) {
			return (rv);
		}
		snprintf(url, urlsz,
		    strcmp(transport, "tcp") == 0
		        ? "tcp://127.0.0.1:%d"
		        : "ws://127.0.0.1:%d/nngbench",
		    port);
	}
	return (0);
}

// Dial url, applying --tcp-nodelay to TCP and WebSocket dialers.
static int
bench_dial(nng_socket s, const char *url)
{
	nng_dialer d;
	int        rv;

	if ((rv = nng_dialer_create(&d, s, url)) != 0) {
		return (rv);
	}
	if (cfg_nodelay >= 0 &&
	    (strncmp(url, "tcp://", 6) == 0 ||
	        strncmp(url, "ws://", 5) == 0)) {
		(void) nng_dialer_set_bool(
		    d, NNG_OPT_TCP_NODELAY, cfg_nodelay != 0);
	}
	return (nng_dialer_start(d, 0));
}

static void
apply_buffers(nng_socket tx, nng_socket rx)
{
	// Not every protocol supports these; ignore errors.
	if (cfg_sndbuf > 0) {
		(void) nng_socket_set_int(tx, NNG_OPT_SENDBUF, cfg_sndbuf);
	}
	if (cfg_rcvbuf > 0) {
		(void) nng_socket_set_int(rx, NNG_OPT_RECVBUF, cfg_rcvbuf);
	}
}

// ---------------------------------------------------------------------
// One-way patterns

typedef struct oneway_case oneway_case;

typedef struct {
	oneway_case *oc;
	nng_socket   s;
	nng_thread  *thr;
	uint64_t     received;
	uint64_t     bytes;
	uint64_t     reordered;
	uint64_t     errors;
	uint64_t     last_seq;
	bool         have_seq;
	bool         warm;
	uint64_t     t_last;
} oneway_rx;

struct oneway_case {
	const proto_desc *pd;
	size_t            size;
	nng_mtx          *mtx;
	nng_cv           *cv;
	int               warm_count; // receivers that saw a warm-up msg
	bool              sending_done;
	oneway_rx         rx[MAX_PEERS];
	int               nrx;
};

static void
oneway_rx_thr(void *arg)
{
	oneway_rx   *r  = arg;
	oneway_case *oc = r->oc;
	nng_msg     *m;
	int          rv;

	for (;;) {
		if ((rv = nng_recvmsg(r->s, &m, 0)) != 0) {
			if (rv == NNG_ETIMEDOUT) {
				bool done;
				nng_mtx_lock(oc->mtx);
				done = oc->sending_done;
				nng_mtx_unlock(oc->mtx);
				if (done) {
					break; // drained
				}
				continue;
			}
			break; // closed
		}
		if (nng_msg_len(m) < MIN_MSG_SIZE) {
			r->errors++;
			nng_msg_free(m);
			continue;
		}
		uint64_t seq = get64(nng_msg_body(m));
		if (seq == WARMUP_SEQ) {
			if (!r->warm) {
				r->warm = true;
				nng_mtx_lock(oc->mtx);
				oc->warm_count++;
				nng_cv_wake(oc->cv);
				nng_mtx_unlock(oc->mtx);
			}
			nng_msg_free(m);
			continue;
		}
		if (nng_msg_len(m) != oc->size) {
			r->errors++;
		}
		if (r->have_seq && seq <= r->last_seq) {
			r->reordered++;
		}
		r->have_seq = true;
		r->last_seq = seq;
		r->received++;
		r->bytes += nng_msg_len(m);
		r->t_last = now_ns();
		nng_msg_free(m);
	}
}

static void
run_oneway(const proto_desc *pd, const char *transport, size_t size, int rate,
    result *res)
{
	oneway_case oc;
	nng_socket  tx;
	char        url[128];
	int         rv;
	int         npeers = pd->multipeer ? cfg_peers : 1;
	uint64_t    sent   = 0;
	uint64_t    t0 = 0, t_send_end = 0, t_end, deadline;

	memset(&oc, 0, sizeof(oc));
	oc.pd      = pd;
	oc.size    = size;
	oc.nrx     = npeers;
	res->peers = npeers;

	if ((rv = pd->open_tx(&tx)) != 0) {
		die("open: %s", nng_strerror(rv));
	}
	if ((rv = listen_any(tx, transport, url, sizeof(url))) != 0) {
		nng_close(tx);
		res->status = "SKIP";
		snprintf(res->note, sizeof(res->note), "listen: %s",
		    nng_strerror(rv));
		return;
	}
	nng_socket_set_ms(tx, NNG_OPT_SENDTIMEO, 5000);
	nng_mtx_alloc(&oc.mtx);
	nng_cv_alloc(&oc.cv, oc.mtx);

	for (int i = 0; i < npeers; i++) {
		oneway_rx *r = &oc.rx[i];
		r->oc        = &oc;
		if ((rv = pd->open_rx(&r->s)) != 0) {
			die("open: %s", nng_strerror(rv));
		}
		if (pd->subscribe) {
			nng_socket_set(r->s, NNG_OPT_SUB_SUBSCRIBE, "", 0);
		}
		apply_buffers(tx, r->s);
		nng_socket_set_ms(r->s, NNG_OPT_RECVTIMEO, 250);
		if ((rv = bench_dial(r->s, url)) != 0) {
			die("dial %s: %s", url, nng_strerror(rv));
		}
		nng_thread_create(&r->thr, oneway_rx_thr, r);
	}

	// Warm up: send marker messages until every receiver has seen one,
	// so that all pipes are attached before measuring.
	deadline = now_ns() + 5000 * (uint64_t) MS_NS;
	for (;;) {
		bool     all;
		nng_msg *m;
		nng_mtx_lock(oc.mtx);
		all = oc.warm_count >= npeers;
		nng_mtx_unlock(oc.mtx);
		if (all) {
			break;
		}
		if (now_ns() > deadline) {
			res->status = "FAIL";
			snprintf(res->note, sizeof(res->note),
			    "receivers did not connect");
			goto out;
		}
		if (make_msg(&m, size, WARMUP_SEQ) == 0 &&
		    nng_sendmsg(tx, m, NNG_FLAG_NONBLOCK) != 0) {
			nng_msg_free(m);
		}
		nng_msleep(1);
	}

	// Measure.
	// With a rate limit, message i is sent no earlier than
	// t0 + i / rate, busy-waiting for precision.  Without one the
	// sender runs as fast as nng_sendmsg() accepts messages.
	t0       = now_ns();
	deadline = t0 + (uint64_t) cfg_duration * MS_NS;
	for (;;) {
		nng_msg *m;
		uint64_t now;
		if (rate > 0) {
			uint64_t due =
			    t0 + sent * 1000000000u / (uint64_t) rate;
			while ((now = now_ns()) < due) {
				// spin
			}
			if (now >= deadline) {
				break;
			}
		} else if ((sent & 0xff) == 0 && now_ns() >= deadline) {
			break;
		}
		if ((rv = make_msg(&m, size, sent)) != 0) {
			die("alloc: %s", nng_strerror(rv));
		}
		if ((rv = nng_sendmsg(tx, m, 0)) != 0) {
			nng_msg_free(m);
			res->errors++;
			snprintf(res->note, sizeof(res->note), "send: %s",
			    nng_strerror(rv));
			break;
		}
		sent++;
	}
	t_send_end = now_ns();

out:
	nng_mtx_lock(oc.mtx);
	oc.sending_done = true;
	nng_mtx_unlock(oc.mtx);
	for (int i = 0; i < npeers; i++) {
		nng_thread_destroy(oc.rx[i].thr);
	}

	if (res->status == NULL) {
		uint64_t expected;
		t_end = t0;
		for (int i = 0; i < npeers; i++) {
			oneway_rx *r = &oc.rx[i];
			res->received += r->received;
			res->reordered += r->reordered;
			res->errors += r->errors;
			res->mbps += (double) r->bytes;
			if (r->t_last > t_end) {
				t_end = r->t_last;
			}
		}
		if (t_send_end > t_end) {
			t_end = t_send_end;
		}
		expected     = pd->fanout ? sent * (uint64_t) npeers : sent;
		res->sent    = sent;
		res->seconds = (double) (t_end - t0) / 1e9;
		if (res->seconds <= 0) {
			res->seconds = 0.001;
		}
		res->send_rate =
		    (double) sent * 1e9 / (double) (t_send_end - t0 + 1);
		res->recv_rate = (double) res->received / res->seconds;
		res->mbps      = res->mbps / res->seconds / 1e6;
		res->loss_pct  = (expected > res->received) ? 100.0 *
		        (double) (expected - res->received) / (double) expected
		                                           : 0;
		res->status    = "OK";
		if (res->reordered || res->errors) {
			res->status = "FAIL";
			snprintf(res->note, sizeof(res->note),
			    "%llu reordered, %llu errors",
			    (unsigned long long) res->reordered,
			    (unsigned long long) res->errors);
		} else if (!pd->lossy && res->received != expected) {
			res->status = "FAIL";
			snprintf(res->note, sizeof(res->note),
			    "lossless protocol delivered %llu of %llu",
			    (unsigned long long) res->received,
			    (unsigned long long) expected);
		}
	}

	for (int i = 0; i < npeers; i++) {
		nng_close(oc.rx[i].s);
	}
	nng_close(tx);
	nng_cv_free(oc.cv);
	nng_mtx_free(oc.mtx);
}

// ---------------------------------------------------------------------
// Raw TCP baseline

typedef struct {
	raw_sock s;
	size_t   size;
	uint64_t received;
	uint64_t bytes;
	uint64_t reordered;
	uint64_t errors;
	uint64_t t_last;
} raw_rx;

static void
raw_nodelay(raw_sock s, int on)
{
	(void) setsockopt(
	    s, IPPROTO_TCP, TCP_NODELAY, (const char *) &on, sizeof(on));
}

// Receiver: read large chunks, split out frames, validate them.  Ends
// when the sender closes its side.
static void
raw_rx_thr(void *arg)
{
	raw_rx  *r       = arg;
	size_t   bufsz   = 256 * 1024;
	uint8_t *buf     = malloc(bufsz);
	size_t   have    = 0;
	uint64_t last    = 0;
	bool     seen    = false;
	size_t   framesz = r->size + 8;

	if (buf == NULL || framesz > bufsz) {
		free(buf);
		buf   = malloc(framesz * 2);
		bufsz = framesz * 2;
		if (buf == NULL) {
			die("out of memory");
		}
	}
	for (;;) {
		long n = (long) recv(
		    r->s, (char *) buf + have, (int) (bufsz - have), 0);
		size_t off = 0;
		if (n <= 0) {
			break;
		}
		have += (size_t) n;
		while (have - off >= 8) {
			uint64_t len = get64(buf + off);
			uint64_t seq;
			if (len != r->size) {
				r->errors++;
				free(buf);
				return; // framing lost; stop
			}
			if (have - off < 8 + len) {
				break;
			}
			seq = get64(buf + off + 8);
			if (seen && seq <= last) {
				r->reordered++;
			}
			seen = true;
			last = seq;
			r->received++;
			r->bytes += len;
			off += 8 + (size_t) len;
		}
		if (off > 0) {
			memmove(buf, buf + off, have - off);
			have -= off;
			r->t_last = now_ns();
		}
	}
	free(buf);
}

static bool
raw_send_all(raw_sock s, const uint8_t *data, size_t len)
{
	while (len > 0) {
		long n = (long) send(s, (const char *) data, (int) len, 0);
		if (n <= 0) {
			return (false);
		}
		data += n;
		len -= (size_t) n;
	}
	return (true);
}

static void
run_rawtcp(const proto_desc *pd, const char *transport, size_t size, int rate,
    result *res)
{
	struct sockaddr_in sa;
	socklen_t          salen = sizeof(sa);
	raw_sock           ls, tx, rxs;
	raw_rx             r;
	nng_thread        *thr;
	uint8_t           *frame;
	uint64_t           sent = 0, t0, t_send_end, t_end, deadline;

	res->peers = 1;
#ifndef _WIN32
	if (strcmp(transport, "ipc") == 0) {
		// The raw baseline for ipc: a Unix domain stream socket.
		int sv[2];
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
			die("raw ipc socketpair failed");
		}
		tx  = sv[0];
		rxs = sv[1];
		goto connected;
	}
#endif
	if (strcmp(transport, "tcp") != 0) {
		res->status = "SKIP";
		snprintf(res->note, sizeof(res->note),
		    "raw baseline: tcp and ipc only");
		return;
	}
#ifdef _WIN32
	{
		WSADATA wsa;
		if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
			die("WSAStartup failed");
		}
	}
#endif
	memset(&sa, 0, sizeof(sa));
	sa.sin_family      = AF_INET;
	sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	sa.sin_port        = 0;
	if ((ls = socket(AF_INET, SOCK_STREAM, 0)) == RAW_BAD_SOCK ||
	    bind(ls, (struct sockaddr *) &sa, sizeof(sa)) != 0 ||
	    listen(ls, 1) != 0 ||
	    getsockname(ls, (struct sockaddr *) &sa, &salen) != 0) {
		die("raw tcp listen failed");
	}
	if ((tx = socket(AF_INET, SOCK_STREAM, 0)) == RAW_BAD_SOCK ||
	    connect(tx, (struct sockaddr *) &sa, sizeof(sa)) != 0) {
		die("raw tcp connect failed");
	}
	if ((rxs = accept(ls, NULL, NULL)) == RAW_BAD_SOCK) {
		die("raw tcp accept failed");
	}
	raw_close(ls);
	raw_nodelay(tx, pd->raw == RAW_NODELAY);
	raw_nodelay(rxs, pd->raw == RAW_NODELAY);
#ifndef _WIN32
connected:
#endif

	memset(&r, 0, sizeof(r));
	r.s    = rxs;
	r.size = size;
	nng_thread_create(&thr, raw_rx_thr, &r);

	if ((frame = malloc(size + 8)) == NULL) {
		die("out of memory");
	}
	memset(frame, 0x5a, size + 8);
	put64(frame, size);

	// Same send loop as run_oneway, with send() in place of
	// nng_sendmsg(): one system call per message.
	t0       = now_ns();
	deadline = t0 + (uint64_t) cfg_duration * MS_NS;
	for (;;) {
		uint64_t now;
		if (rate > 0) {
			uint64_t due =
			    t0 + sent * 1000000000u / (uint64_t) rate;
			while ((now = now_ns()) < due) {
				// spin
			}
			if (now >= deadline) {
				break;
			}
		} else if ((sent & 0xff) == 0 && now_ns() >= deadline) {
			break;
		}
		put64(frame + 8, sent);
		if (!raw_send_all(tx, frame, size + 8)) {
			res->errors++;
			snprintf(res->note, sizeof(res->note), "send failed");
			break;
		}
		sent++;
	}
	t_send_end = now_ns();
	raw_close(tx); // receiver sees EOF after draining
	nng_thread_destroy(thr);
	raw_close(rxs);
	free(frame);

	t_end          = r.t_last > t_send_end ? r.t_last : t_send_end;
	res->sent      = sent;
	res->received  = r.received;
	res->reordered = r.reordered;
	res->errors += r.errors;
	res->seconds   = (double) (t_end - t0) / 1e9;
	res->send_rate = (double) sent * 1e9 / (double) (t_send_end - t0 + 1);
	res->recv_rate = (double) r.received / res->seconds;
	res->mbps      = (double) r.bytes / res->seconds / 1e6;
	res->loss_pct  = sent > r.received
	    ? 100.0 * (double) (sent - r.received) / (double) sent
	    : 0;
	res->status    = "OK";
	if (res->reordered || res->errors || r.received != sent) {
		res->status = "FAIL";
		snprintf(res->note, sizeof(res->note),
		    "delivered %llu of %llu, %llu reordered, %llu errors",
		    (unsigned long long) r.received, (unsigned long long) sent,
		    (unsigned long long) res->reordered,
		    (unsigned long long) res->errors);
	}
}

// One-way run: an nng protocol, or the raw TCP baseline.
static void
run_oneway_any(const proto_desc *pd, const char *transport, size_t size,
    int rate, result *res)
{
	if (pd->raw) {
		run_rawtcp(pd, transport, size, rate, res);
	} else {
		run_oneway(pd, transport, size, rate, res);
	}
}

// ---------------------------------------------------------------------
// Round-trip patterns

typedef struct {
	nng_socket  s;
	nng_thread *thr;
	size_t      size;
	uint64_t    deadline;
	uint64_t    id;
	uint64_t    done;
	uint64_t    errors;
	uint64_t    rtt_total; // ns
	char        err[64];
} rt_client;

typedef struct {
	nng_socket  s;
	nng_thread *thr;
	nng_mtx    *mtx; // protects stop
	bool        stop;
} rt_server;

static bool
rt_server_stopping(rt_server *sv)
{
	bool stop;
	nng_mtx_lock(sv->mtx);
	stop = sv->stop;
	nng_mtx_unlock(sv->mtx);
	return (stop);
}

static void
rt_server_thr(void *arg)
{
	rt_server *sv = arg;
	nng_ctx    ctx;
	nng_msg   *m;

	if (nng_ctx_open(&ctx, sv->s) != 0) {
		return;
	}
	// Poll for stop, so the thread ends before its socket is closed.
	nng_ctx_set_ms(ctx, NNG_OPT_RECVTIMEO, 20);
	while (!rt_server_stopping(sv)) {
		int rv;
		if ((rv = nng_ctx_recvmsg(ctx, &m, 0)) == NNG_ETIMEDOUT) {
			continue;
		}
		if (rv != 0) {
			break; // socket closed
		}
		if (nng_ctx_sendmsg(ctx, m, 0) != 0) {
			nng_msg_free(m);
		}
	}
	nng_ctx_close(ctx);
}

static void
rt_client_thr(void *arg)
{
	rt_client *c = arg;
	nng_ctx    ctx;
	uint64_t   seq = c->id << 40;
	int        rv;

	if ((rv = nng_ctx_open(&ctx, c->s)) != 0) {
		c->errors++;
		snprintf(c->err, sizeof(c->err), "ctx: %s", nng_strerror(rv));
		return;
	}
	nng_ctx_set_ms(ctx, NNG_OPT_RECVTIMEO, 5000);
	nng_ctx_set_ms(ctx, NNG_OPT_SENDTIMEO, 5000);
	while (now_ns() < c->deadline) {
		nng_msg *m;
		uint64_t start = now_ns();
		if ((rv = make_msg(&m, c->size, seq)) != 0) {
			die("alloc: %s", nng_strerror(rv));
		}
		if ((rv = nng_ctx_sendmsg(ctx, m, 0)) != 0) {
			nng_msg_free(m);
			c->errors++;
			snprintf(c->err, sizeof(c->err), "send: %s",
			    nng_strerror(rv));
			break;
		}
		if ((rv = nng_ctx_recvmsg(ctx, &m, 0)) != 0) {
			c->errors++;
			snprintf(c->err, sizeof(c->err), "recv: %s",
			    nng_strerror(rv));
			break;
		}
		if (nng_msg_len(m) != c->size ||
		    get64(nng_msg_body(m)) != seq) {
			c->errors++;
			snprintf(c->err, sizeof(c->err), "bad reply");
		}
		nng_msg_free(m);
		c->rtt_total += now_ns() - start;
		c->done++;
		seq++;
	}
	nng_ctx_close(ctx);
}

// For surveys, a survey sent before the respondent's pipe is attached
// goes nowhere.  Probe with short surveys until one is answered.
static int
rt_warmup(const proto_desc *pd, nng_socket s, size_t size)
{
	nng_ctx  ctx;
	nng_time deadline = nng_clock() + 5000;
	int      rv;

	if ((rv = nng_ctx_open(&ctx, s)) != 0) {
		return (rv);
	}
	if (pd->survey) {
		nng_ctx_set_ms(ctx, NNG_OPT_SURVEYOR_SURVEYTIME, 100);
	} else {
		nng_ctx_set_ms(ctx, NNG_OPT_RECVTIMEO, 5000);
	}
	rv = NNG_ETIMEDOUT;
	while (nng_clock() < deadline) {
		nng_msg *m;
		if (make_msg(&m, size, WARMUP_SEQ) != 0) {
			break;
		}
		if (nng_ctx_sendmsg(ctx, m, 0) != 0) {
			nng_msg_free(m);
			nng_msleep(10);
			continue;
		}
		if (nng_ctx_recvmsg(ctx, &m, 0) == 0) {
			nng_msg_free(m);
			rv = 0;
			break;
		}
	}
	nng_ctx_close(ctx);
	return (rv);
}

static void
run_roundtrip(
    const proto_desc *pd, const char *transport, size_t size, result *res)
{
	static rt_client clients[MAX_DEPTH];
	static rt_server servers[MAX_DEPTH];
	nng_socket       cs, ss;
	char             url[128];
	int              rv;
	uint64_t         t0, t1;
	uint64_t         rtt_total = 0;

	res->peers = 1;
	if ((rv = pd->open_rx(&ss)) != 0 || (rv = pd->open_tx(&cs)) != 0) {
		die("open: %s", nng_strerror(rv));
	}
	if ((rv = listen_any(ss, transport, url, sizeof(url))) != 0) {
		nng_close(ss);
		nng_close(cs);
		res->status = "SKIP";
		snprintf(res->note, sizeof(res->note), "listen: %s",
		    nng_strerror(rv));
		return;
	}
	apply_buffers(cs, ss);
	if (pd->survey) {
		nng_socket_set_ms(cs, NNG_OPT_SURVEYOR_SURVEYTIME, 5000);
	} else {
		nng_socket_set_ms(cs, NNG_OPT_REQ_RESENDTIME, 60000);
	}
	for (int i = 0; i < cfg_depth; i++) {
		servers[i].s    = ss;
		servers[i].stop = false;
		if (servers[i].mtx == NULL &&
		    (rv = nng_mtx_alloc(&servers[i].mtx)) != 0) {
			die("mutex: %s", nng_strerror(rv));
		}
		nng_thread_create(&servers[i].thr, rt_server_thr, &servers[i]);
	}
	if ((rv = bench_dial(cs, url)) != 0) {
		die("dial %s: %s", url, nng_strerror(rv));
	}
	if ((rv = rt_warmup(pd, cs, size)) != 0) {
		res->status = "FAIL";
		snprintf(res->note, sizeof(res->note), "warm-up: %s",
		    nng_strerror(rv));
		goto out;
	}

	t0 = now_ns();
	for (int i = 0; i < cfg_depth; i++) {
		rt_client *c = &clients[i];
		memset(c, 0, sizeof(*c));
		c->s        = cs;
		c->size     = size;
		c->id       = (uint64_t) i;
		c->deadline = t0 + (uint64_t) cfg_duration * MS_NS;
		nng_thread_create(&c->thr, rt_client_thr, c);
	}
	for (int i = 0; i < cfg_depth; i++) {
		nng_thread_destroy(clients[i].thr);
	}
	t1 = now_ns();

	for (int i = 0; i < cfg_depth; i++) {
		res->received += clients[i].done;
		res->errors += clients[i].errors;
		rtt_total += clients[i].rtt_total;
		if (clients[i].err[0] != '\0' && res->note[0] == '\0') {
			snprintf(res->note, sizeof(res->note), "%s",
			    clients[i].err);
		}
	}
	res->sent      = res->received;
	res->seconds   = (double) (t1 - t0) / 1e9;
	res->recv_rate = (double) res->received / res->seconds;
	res->send_rate = res->recv_rate;
	res->mbps      = res->recv_rate * (double) size / 1e6;
	res->rtt_us    = res->received
	    ? (double) rtt_total / 1e3 / (double) res->received
	    : 0;
	res->status    = res->errors ? "FAIL" : "OK";

out:
	// Stop the server threads before closing the sockets they use.
	for (int i = 0; i < cfg_depth; i++) {
		if (servers[i].mtx != NULL) {
			nng_mtx_lock(servers[i].mtx);
			servers[i].stop = true;
			nng_mtx_unlock(servers[i].mtx);
		}
	}
	for (int i = 0; i < cfg_depth; i++) {
		if (servers[i].thr != NULL) {
			nng_thread_destroy(servers[i].thr);
			servers[i].thr = NULL;
		}
	}
	nng_close(cs);
	nng_close(ss);
}

// ---------------------------------------------------------------------
// Loss onset search

#define ONSET_START 1000
#define ONSET_MAX 100000000
#define ONSET_PRECISION 1.05

// Run one probe at the given rate.  Returns true if every message
// offered at that rate was delivered (within the loss threshold).
// This also fails when the sender cannot keep up with the rate, which
// is how lossless (back-pressured) protocols reach their limit.
static bool
onset_probe(const proto_desc *pd, const char *transport, size_t size, int rate,
    result *probe)
{
	double offered;
	int    f;

	memset(probe, 0, sizeof(*probe));
	probe->proto     = pd->name;
	probe->transport = transport;
	probe->size      = size;
	probe->rate      = rate;
	probe->depth     = 1;
	run_oneway_any(pd, transport, size, rate, probe);
	if (strcmp(probe->status, "OK") != 0) {
		return (false);
	}
	f       = pd->fanout ? probe->peers : 1;
	offered = (double) rate * (double) cfg_duration / 1000.0 * f;
	return ((double) probe->received >=
	    offered * (1.0 - cfg_loss_thr / 100.0));
}

static void
run_onset(
    const proto_desc *pd, const char *transport, size_t size, result *res)
{
	result probe;
	result best;
	int    lo     = 0; // highest rate that passed
	int    hi     = 0; // lowest rate that failed
	int    rate   = ONSET_START;
	int    probes = 0;

	memset(&best, 0, sizeof(best));

	// Exponential phase: find a bracket [lo, hi).
	for (;;) {
		bool ok = onset_probe(pd, transport, size, rate, &probe);
		probes++;
		if (strcmp(probe.status, "OK") != 0) {
			goto done; // validation failure or skip: report as is
		}
		if (!ok) {
			hi = rate;
			if (lo == 0) {
				best = probe; // nothing passed; show this one
			}
			break;
		}
		lo   = rate;
		best = probe;
		if (rate >= ONSET_MAX / 2) {
			break; // no loss found up to the cap
		}
		rate *= 2;
	}

	// Bisect.
	while (lo > 0 && hi > 0 && (double) hi / lo > ONSET_PRECISION) {
		int  mid = lo + (hi - lo) / 2;
		bool ok  = onset_probe(pd, transport, size, mid, &probe);
		probes++;
		if (strcmp(probe.status, "OK") != 0) {
			goto done;
		}
		if (ok) {
			lo   = mid;
			best = probe;
		} else {
			hi = mid;
		}
	}
	probe = best;

done:
	*res            = probe;
	res->rate       = -1; // marks an onset row
	res->onset      = lo;
	res->first_loss = hi;
	res->probes     = probes;
}

// ---------------------------------------------------------------------
// Output

static void
print_onset_header(void)
{
	printf("%-9s %-7s %8s %5s %12s %12s %12s %10s %7s %6s  %s\n",
	    "protocol", "transp", "size", "peers", "lossless/s", "1st-loss/s",
	    "recv/s", "MB/s", "loss%", "probes", "status");
}

static void
print_onset_result(const result *r)
{
	char onset[24];
	char first[24] = "-";

	if (strcmp(r->status, "SKIP") == 0) {
		printf("%-9s %-7s %8zu %5s %12s %12s %12s %10s %7s %6s  SKIP "
		       "%s\n",
		    r->proto, r->transport, r->size, "-", "-", "-", "-", "-",
		    "-", "-", r->note);
		return;
	}
	if (r->onset > 0) {
		snprintf(onset, sizeof(onset), "%.0f", r->onset);
	} else {
		snprintf(onset, sizeof(onset), "<%d", ONSET_START);
	}
	if (r->first_loss > 0) {
		snprintf(first, sizeof(first), "%.0f", r->first_loss);
	}
	printf(
	    "%-9s %-7s %8zu %5d %12s %12s %12.0f %10.1f %7.2f %6d  %s%s%s\n",
	    r->proto, r->transport, r->size, r->peers, onset, first,
	    r->recv_rate, r->mbps, r->loss_pct, r->probes, r->status,
	    r->note[0] ? " " : "", r->note);
	fflush(stdout);
}

static void
print_header(void)
{
	printf("%-9s %-7s %8s %5s %9s %12s %12s %10s %7s %8s  %s\n",
	    "protocol", "transp", "size", "peers", "rate", "sent/s", "recv/s",
	    "MB/s", "loss%", "rtt-us", "status");
}

static void
print_result(const result *r)
{
	if (strcmp(r->status, "SKIP") == 0) {
		printf(
		    "%-9s %-7s %8zu %5s %9s %12s %12s %10s %7s %8s  SKIP %s\n",
		    r->proto, r->transport, r->size, "-", "-", "-", "-", "-",
		    "-", "-", r->note);
		return;
	}
	char rtt[16] = "-";
	char loss[16];
	if (r->rtt_us > 0) {
		snprintf(rtt, sizeof(rtt), "%.1f", r->rtt_us);
	}
	char rate[16] = "max";
	if (r->rtt_us > 0) {
		snprintf(
		    rate, sizeof(rate), "-"); // round trip: not rate limited
	} else if (r->rate > 0) {
		snprintf(rate, sizeof(rate), "%d", r->rate);
	}
	snprintf(loss, sizeof(loss), "%.1f", r->loss_pct);
	printf("%-9s %-7s %8zu %5d %9s %12.0f %12.0f %10.1f %7s %8s  %s%s%s\n",
	    r->proto, r->transport, r->size, r->peers, rate, r->send_rate,
	    r->recv_rate, r->mbps, loss, rtt, r->status, r->note[0] ? " " : "",
	    r->note);
	fflush(stdout);
}

static const char *csv_header =
    "label,protocol,transport,size,peers,depth,rate,sndbuf,rcvbuf,"
    "duration_ms,"
    "seconds,sent,received,send_rate,recv_rate,mbps,loss_pct,reordered,"
    "errors,rtt_us,onset_rate,first_loss_rate,status,note\n";

static void
csv_result(FILE *f, const result *r)
{
	fprintf(f,
	    "%s,%s,%s,%zu,%d,%d,%d,%d,%d,%d,%.3f,%llu,%llu,%.1f,%.1f,%.3f,%."
	    "3f,"
	    "%llu,%llu,%.2f,%.0f,%.0f,%s,\"%s\"\n",
	    cfg_label, r->proto, r->transport, r->size, r->peers, r->depth,
	    r->rate, cfg_sndbuf, cfg_rcvbuf, (int) cfg_duration, r->seconds,
	    (unsigned long long) r->sent, (unsigned long long) r->received,
	    r->send_rate, r->recv_rate, r->mbps, r->loss_pct,
	    (unsigned long long) r->reordered, (unsigned long long) r->errors,
	    r->rtt_us, r->onset, r->first_loss, r->status, r->note);
	fflush(f);
}

// ---------------------------------------------------------------------
// Compare two CSV files produced by --csv.

typedef struct {
	char   key[128];
	double value; // onset rate for onset rows, else delivered rate
	double recv_rate;
	double loss_pct;
	char   status[8];
} csv_row;

static int
csv_load(const char *path, csv_row **rowsp)
{
	FILE    *f;
	char     line[1024];
	csv_row *rows = NULL;
	int      n = 0, cap = 0;

	if ((f = fopen(path, "r")) == NULL) {
		die("cannot open %s", path);
	}
	while (fgets(line, sizeof(line), f) != NULL) {
		char *fld[24];
		int   nf = 0;
		char *p  = line;
		if (strncmp(line, "label,", 6) == 0) {
			continue;
		}
		while (nf < 24 && p != NULL) {
			fld[nf++] = p;
			if ((p = strchr(p, ',')) != NULL) {
				*p++ = '\0';
			}
		}
		if (nf < 23) {
			continue;
		}
		if (n == cap) {
			cap  = cap ? cap * 2 : 64;
			rows = realloc(rows, sizeof(*rows) * (size_t) cap);
			if (rows == NULL) {
				die("out of memory");
			}
		}
		// key: protocol, transport, size, peers, depth, rate
		snprintf(rows[n].key, sizeof(rows[n].key), "%s,%s,%s,%s,%s,%s",
		    fld[1], fld[2], fld[3], fld[4], fld[5], fld[6]);
		rows[n].recv_rate = atof(fld[14]);
		rows[n].loss_pct  = atof(fld[16]);
		rows[n].value = strcmp(fld[6], "-1") == 0 ? atof(fld[20])
		                                          : rows[n].recv_rate;
		snprintf(
		    rows[n].status, sizeof(rows[n].status), "%s", fld[22]);
		n++;
	}
	fclose(f);
	*rowsp = rows;
	return (n);
}

// Best (highest) delivered rate for key among rows, with the loss and
// status of that sample.  Several rounds may be concatenated into one
// file; taking the best of them reduces scheduling noise.
static const csv_row *
csv_best(const csv_row *rows, int n, const char *key, int *count)
{
	const csv_row *best = NULL;
	*count              = 0;
	for (int i = 0; i < n; i++) {
		if (strcmp(rows[i].key, key) != 0) {
			continue;
		}
		if (strcmp(rows[i].status, "FAIL") == 0) {
			return (&rows[i]); // any failure is reported
		}
		(*count)++;
		if (best == NULL || rows[i].value > best->value) {
			best = &rows[i];
		}
	}
	return (best);
}

static int
do_compare(const char *a, const char *b)
{
	csv_row *ra, *rb;
	int      na     = csv_load(a, &ra);
	int      nb     = csv_load(b, &rb);
	int      rounds = 0;

	printf("A = %s\nB = %s\n\n", a, b);
	printf("%-9s %-7s %8s %5s %5s %9s %12s %12s %8s %7s %7s\n", "protocol",
	    "transp", "size", "peers", "depth", "rate", "A msg/s", "B msg/s",
	    "B/A", "A loss%", "B loss%");
	for (int i = 0; i < na; i++) {
		const csv_row *ba, *bb;
		int            ca, cb;
		char proto[32], tr[32], size[32], peers[16], depth[16];
		char rate[16];
		bool seen = false;

		// Only handle the first occurrence of each key.
		for (int k = 0; k < i && !seen; k++) {
			seen = strcmp(ra[k].key, ra[i].key) == 0;
		}
		if (seen) {
			continue;
		}
		ba = csv_best(ra, na, ra[i].key, &ca);
		bb = csv_best(rb, nb, ra[i].key, &cb);
		if (ba == NULL || bb == NULL ||
		    strcmp(ba->status, "SKIP") == 0 ||
		    strcmp(bb->status, "SKIP") == 0) {
			continue;
		}
		if (sscanf(ra[i].key,
		        "%31[^,],%31[^,],%31[^,],%15[^,],%15[^,],%15s", proto,
		        tr, size, peers, depth, rate) != 6) {
			continue;
		}
		if (ca > rounds) {
			rounds = ca;
		}
		printf("%-9s %-7s %8s %5s %5s %9s %12.0f %12.0f %7.2fx "
		       "%7.1f %7.1f%s\n",
		    proto, tr, size, peers, depth,
		    strcmp(rate, "0") == 0        ? "max"
		        : strcmp(rate, "-1") == 0 ? "onset"
		                                  : rate,
		    ba->value, bb->value,
		    ba->value > 0 ? bb->value / ba->value : 0.0, ba->loss_pct,
		    bb->loss_pct,
		    (strcmp(ba->status, "FAIL") == 0 ||
		        strcmp(bb->status, "FAIL") == 0)
		        ? "  FAIL"
		        : "");
	}
	printf("\nmsg/s is delivered messages per second (round trips for "
	       "reqrep and survey);\nfor rate=onset rows it is the highest "
	       "offered rate delivered without loss.\n");
	if (rounds > 1) {
		printf("Best of %d rounds per row.\n", rounds);
	}
	free(ra);
	free(rb);
	return (0);
}

// ---------------------------------------------------------------------
// Command line

static int
split_list(char *s, char **out, int max)
{
	int n = 0;
	for (char *tok = strtok(s, ","); tok != NULL && n < max;
	    tok        = strtok(NULL, ",")) {
		out[n++] = tok;
	}
	return (n);
}

// Restrict the process to the CPUs in list (e.g. "0-3,6").  This must
// run before the library starts its threads, which inherit the
// affinity; nng creates them when the first socket is opened.
#define MAX_CPUS 1024
static void
set_cpus(const char *list)
{
	bool        cpus[MAX_CPUS] = { false };
	int         ncpu           = 0;
	const char *p              = list;

	while (*p != '\0') {
		char *end;
		long  lo = strtol(p, &end, 10);
		long  hi = lo;
		if (end == p || lo < 0 || lo >= MAX_CPUS) {
			die("bad CPU list '%s'", list);
		}
		p = end;
		if (*p == '-') {
			p++;
			hi = strtol(p, &end, 10);
			if (end == p || hi < lo || hi >= MAX_CPUS) {
				die("bad CPU list '%s'", list);
			}
			p = end;
		}
		for (long c = lo; c <= hi; c++) {
			ncpu += cpus[c] ? 0 : 1;
			cpus[c] = true;
		}
		if (*p == ',') {
			p++;
		} else if (*p != '\0') {
			die("bad CPU list '%s'", list);
		}
	}
	if (ncpu == 0) {
		die("empty CPU list");
	}
#if defined(__linux__)
	cpu_set_t set;
	CPU_ZERO(&set);
	for (int c = 0; c < MAX_CPUS && c < CPU_SETSIZE; c++) {
		if (cpus[c]) {
			CPU_SET(c, &set);
		}
	}
	if (sched_setaffinity(0, sizeof(set), &set) != 0) {
		die("cannot set CPU affinity to '%s'", list);
	}
#elif defined(_WIN32)
	DWORD_PTR mask = 0;
	for (int c = 0; c < MAX_CPUS; c++) {
		if (cpus[c]) {
			if (c >= (int) (sizeof(mask) * 8)) {
				die("CPU %d out of range for this platform",
				    c);
			}
			mask |= ((DWORD_PTR) 1) << c;
		}
	}
	if (!SetProcessAffinityMask(GetCurrentProcess(), mask)) {
		die("cannot set CPU affinity to '%s'", list);
	}
#else
	die("--cpus is not supported on this platform");
#endif
}

static void
usage(void)
{
	printf(
	    "Usage: nngbench [options]\n"
	    "       nngbench --compare A.csv B.csv\n"
	    "\n"
	    "Runs a local throughput benchmark for each combination of\n"
	    "protocol, transport and message size.\n"
	    "\n"
	    "  -p, --proto LIST      protocols (default: all)\n"
	    "                        rawtcp,rawtcp-nagle,pair0,pair1,\n"
	    "                        pushpull,pubsub,bus,reqrep,survey\n"
	    "                        (rawtcp: plain TCP sockets, no nng, "
	    "with\n"
	    "                        TCP_NODELAY like nng; rawtcp-nagle: the\n"
	    "                        same without TCP_NODELAY; tcp, and ipc\n"
	    "                        as a Unix socket on POSIX)\n"
	    "  -t, --transport LIST  transports (default: "
	    "inproc,ipc,tcp,ws)\n"
	    "  -s, --size LIST       message sizes in bytes, >= 8\n"
	    "                        (default: 64,1024,16384)\n"
	    "  -d, --duration MS     duration of each run (default: 1000)\n"
	    "  -n, --peers N         receivers for pushpull, pubsub, bus\n"
	    "                        (default: 1)\n"
	    "  -r, --rate LIST       sender rate limits in msg/s for one-way\n"
	    "                        protocols; 'max' = unlimited (default)\n"
	    "                        e.g. --rate 10000,50000,100000,max\n"
	    "  -q, --depth N         concurrent contexts for reqrep, survey\n"
	    "                        (default: 1)\n"
	    "      --sndbuf N        set NNG_OPT_SENDBUF on the sender\n"
	    "      --rcvbuf N        set NNG_OPT_RECVBUF on receivers\n"
	    "  -c, --csv FILE        also write results as CSV\n"
	    "  -l, --label TEXT      label stored in the CSV (e.g. "
	    "baseline)\n"
	    "      --quiet           only print the summary\n"
	    "      --onset           for one-way protocols, search for the\n"
	    "                        highest rate delivered without loss\n"
	    "                        (where loss starts); ignores --rate\n"
	    "      --loss-threshold PCT  loss tolerated by --onset, in\n"
	    "                        percent (default: 0.1)\n"
	    "      --tcp-nodelay on|off  set NNG_OPT_TCP_NODELAY on nng tcp "
	    "and\n"
	    "                        ws endpoints (nng default: on)\n"
	    "      --cpus LIST       run on these CPUs only, e.g. 0-3 or 0,2\n"
	    "                        (Linux and Windows); pinning reduces\n"
	    "                        the cost of waking idle cores\n"
	    "      --compare A B     compare two CSV result files\n"
	    "\n"
	    "Rates for one-way protocols are messages per second; for\n"
	    "reqrep and survey they are completed round trips per second.\n"
	    "MB/s is delivered payload in one direction.  Exit status is\n"
	    "1 if any validation failed (loss on a lossless protocol,\n"
	    "reordering, duplicates, corrupt or missing replies).\n");
}

enum {
	OPT_PROTO = 1,
	OPT_TRANSPORT,
	OPT_SIZE,
	OPT_DURATION,
	OPT_PEERS,
	OPT_DEPTH,
	OPT_RATE,
	OPT_SNDBUF,
	OPT_RCVBUF,
	OPT_CSV,
	OPT_LABEL,
	OPT_QUIET,
	OPT_ONSET,
	OPT_LOSS_THR,
	OPT_COMPARE,
	OPT_CPUS,
	OPT_NODELAY,
	OPT_HELP,
};

static nng_optspec optspecs[] = {
	{ "proto", 'p', OPT_PROTO, true },
	{ "transport", 't', OPT_TRANSPORT, true },
	{ "size", 's', OPT_SIZE, true },
	{ "duration", 'd', OPT_DURATION, true },
	{ "peers", 'n', OPT_PEERS, true },
	{ "depth", 'q', OPT_DEPTH, true },
	{ "rate", 'r', OPT_RATE, true },
	{ "sndbuf", 0, OPT_SNDBUF, true },
	{ "rcvbuf", 0, OPT_RCVBUF, true },
	{ "csv", 'c', OPT_CSV, true },
	{ "label", 'l', OPT_LABEL, true },
	{ "quiet", 0, OPT_QUIET, false },
	{ "onset", 0, OPT_ONSET, false },
	{ "loss-threshold", 0, OPT_LOSS_THR, true },
	{ "compare", 0, OPT_COMPARE, false },
	{ "cpus", 0, OPT_CPUS, true },
	{ "tcp-nodelay", 0, OPT_NODELAY, true },
	{ "help", 'h', OPT_HELP, false },
	{ NULL, 0, 0, false },
};

static int
parse_int(const char *arg, const char *what, int lo, int hi)
{
	char *end;
	long  v = strtol(arg, &end, 10);
	if (*arg == '\0' || *end != '\0' || v < lo || v > hi) {
		die("bad %s '%s' (expected %d..%d)", what, arg, lo, hi);
	}
	return ((int) v);
}

// Run one benchmark case, print and record it.  Returns false if it
// failed validation.
static bool
run_case(const proto_desc *pd, const char *transport, size_t size, int rate,
    FILE *csv, int *runs)
{
	result r;
	memset(&r, 0, sizeof(r));
	r.proto     = pd->name;
	r.transport = transport;
	r.size      = size;
	r.rate      = rate;
	r.depth     = pd->pat == PAT_ROUNDTRIP ? cfg_depth : 1;
	if (cfg_onset) {
		if (pd->pat == PAT_ONEWAY) {
			run_onset(pd, transport, size, &r);
		} else {
			r.rate   = -1;
			r.status = "SKIP";
			snprintf(r.note, sizeof(r.note),
			    "no loss onset for round-trip protocols");
		}
	} else if (pd->pat == PAT_ONEWAY) {
		run_oneway_any(pd, transport, size, rate, &r);
	} else {
		run_roundtrip(pd, transport, size, &r);
	}
	if (!cfg_quiet || strcmp(r.status, "FAIL") == 0) {
		if (cfg_onset) {
			print_onset_result(&r);
		} else {
			print_result(&r);
		}
	}
	if (csv != NULL) {
		csv_result(csv, &r);
	}
	if (strcmp(r.status, "SKIP") != 0) {
		(*runs)++;
	}
	return (strcmp(r.status, "FAIL") != 0);
}

int
main(int argc, char **argv)
{
	char       *proto_list[MAX_LIST];
	char       *tr_list[MAX_LIST];
	size_t      sizes[MAX_LIST] = { 64, 1024, 16384 };
	int         rates[MAX_LIST] = { 0 };
	int         nrates          = 1;
	int         nproto = 0, ntr = 0, nsizes = 3;
	const char *csv_path = NULL;
	FILE       *csv      = NULL;
	bool        compare  = false;
	int         val, idx = 1, rv;
	char       *arg;
	int         failures = 0, runs = 0;

	while ((rv = nng_opts_parse(argc, argv, optspecs, &val, &arg, &idx)) ==
	    0) {
		switch (val) {
		case OPT_PROTO:
			nproto = split_list(arg, proto_list, MAX_LIST);
			break;
		case OPT_TRANSPORT:
			ntr = split_list(arg, tr_list, MAX_LIST);
			break;
		case OPT_SIZE: {
			char *tmp[MAX_LIST];
			nsizes = split_list(arg, tmp, MAX_LIST);
			for (int i = 0; i < nsizes; i++) {
				sizes[i] = (size_t) parse_int(tmp[i], "size",
				    MIN_MSG_SIZE, 64 * 1024 * 1024);
			}
			break;
		}
		case OPT_DURATION:
			cfg_duration =
			    parse_int(arg, "duration", 10, 3600 * 1000);
			break;
		case OPT_PEERS:
			cfg_peers = parse_int(arg, "peers", 1, MAX_PEERS);
			break;
		case OPT_RATE: {
			char *tmp[MAX_LIST];
			nrates = split_list(arg, tmp, MAX_LIST);
			for (int i = 0; i < nrates; i++) {
				rates[i] = strcmp(tmp[i], "max") == 0
				    ? 0
				    : parse_int(tmp[i], "rate", 1, 100000000);
			}
			break;
		}
		case OPT_DEPTH:
			cfg_depth = parse_int(arg, "depth", 1, MAX_DEPTH);
			break;
		case OPT_SNDBUF:
			cfg_sndbuf = parse_int(arg, "sndbuf", 1, 8192);
			break;
		case OPT_RCVBUF:
			cfg_rcvbuf = parse_int(arg, "rcvbuf", 1, 8192);
			break;
		case OPT_CSV:
			csv_path = arg;
			break;
		case OPT_LABEL:
			cfg_label = arg;
			break;
		case OPT_QUIET:
			cfg_quiet = true;
			break;
		case OPT_ONSET:
			cfg_onset = true;
			break;
		case OPT_LOSS_THR: {
			char *end;
			cfg_loss_thr = strtod(arg, &end);
			if (*arg == '\0' || *end != '\0' || cfg_loss_thr < 0 ||
			    cfg_loss_thr >= 100) {
				die("bad loss threshold '%s' (percent, "
				    "0..<100)",
				    arg);
			}
			break;
		}
		case OPT_COMPARE:
			compare = true;
			break;
		case OPT_CPUS:
			cfg_cpus = arg;
			break;
		case OPT_NODELAY:
			if (strcmp(arg, "on") == 0 || strcmp(arg, "1") == 0) {
				cfg_nodelay = 1;
			} else if (strcmp(arg, "off") == 0 ||
			    strcmp(arg, "0") == 0) {
				cfg_nodelay = 0;
			} else {
				die("bad --tcp-nodelay '%s' (on or off)", arg);
			}
			break;
		case OPT_HELP:
			usage();
			return (0);
		}
	}
	if (rv != -1) {
		usage();
		return (2);
	}
	if (compare) {
		if (argc - idx != 2) {
			die("--compare needs two CSV files");
		}
		return (do_compare(argv[idx], argv[idx + 1]));
	}
	if (idx != argc) {
		die("unexpected argument '%s'", argv[idx]);
	}
	if (cfg_cpus != NULL) {
		set_cpus(cfg_cpus); // before any socket starts nng threads
	}
	if (nproto == 0) {
		for (size_t i = 0; i < NPROTOS; i++) {
			proto_list[nproto++] = (char *) protos[i].name;
		}
	}
	if (ntr == 0) {
		for (size_t i = 0; i < NTRANSPORTS; i++) {
			tr_list[ntr++] = (char *) all_transports[i];
		}
	}
	for (int i = 0; i < nproto; i++) {
		bool found = false;
		for (size_t j = 0; j < NPROTOS; j++) {
			found = found ||
			    strcmp(proto_list[i], protos[j].name) == 0;
		}
		if (!found) {
			char avail[256] = "";
			for (size_t j = 0; j < NPROTOS; j++) {
				strncat(avail, j ? "," : "",
				    sizeof(avail) - strlen(avail) - 1);
				strncat(avail, protos[j].name,
				    sizeof(avail) - strlen(avail) - 1);
			}
			die("unknown or disabled protocol '%s' (available: "
			    "%s)",
			    proto_list[i], avail);
		}
	}
	for (int i = 0; i < ntr; i++) {
		bool found = false;
		for (size_t j = 0; j < NTRANSPORTS; j++) {
			found = found ||
			    strcmp(tr_list[i], all_transports[j]) == 0;
		}
		if (!found) {
			die("unknown transport '%s' (available: "
			    "inproc,ipc,tcp,ws)",
			    tr_list[i]);
		}
	}
	if (csv_path != NULL) {
		if ((csv = fopen(csv_path, "w")) == NULL) {
			die("cannot create %s", csv_path);
		}
		fputs(csv_header, csv);
	}

	printf("nngbench: nng %s, duration %d ms, peers %d, depth %d",
	    nng_version(), (int) cfg_duration, cfg_peers, cfg_depth);
	if (cfg_sndbuf) {
		printf(", sndbuf %d", cfg_sndbuf);
	}
	if (cfg_rcvbuf) {
		printf(", rcvbuf %d", cfg_rcvbuf);
	}
	if (cfg_onset) {
		printf(", loss onset search (threshold %.2f%%)", cfg_loss_thr);
	}
	if (cfg_cpus != NULL) {
		printf(", cpus %s", cfg_cpus);
	}
	if (cfg_nodelay >= 0) {
		printf(", tcp-nodelay %s", cfg_nodelay ? "on" : "off");
	}
	printf("\n\n");
	if (cfg_onset) {
		print_onset_header();
	} else {
		print_header();
	}

	for (int i = 0; i < nproto; i++) {
		const proto_desc *pd = NULL;
		for (size_t j = 0; j < NPROTOS; j++) {
			if (strcmp(proto_list[i], protos[j].name) == 0) {
				pd = &protos[j];
			}
		}
		// Rate limits only apply to one-way protocols.
		int nr = (pd->pat == PAT_ONEWAY && !cfg_onset) ? nrates : 1;
		for (int t = 0; t < ntr; t++) {
			for (int s = 0; s < nsizes; s++) {
				for (int k = 0; k < nr; k++) {
					int rate = pd->pat == PAT_ONEWAY
					    ? rates[k]
					    : 0;
					if (!run_case(pd, tr_list[t], sizes[s],
					        rate, csv, &runs)) {
						failures++;
					}
				}
			}
		}
	}
	if (csv != NULL) {
		fclose(csv);
	}
	printf("\n%d runs, %d failed\n", runs, failures);
	return (failures ? 1 : 0);
}
