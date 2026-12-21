//
// Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
// Copyright 2018 Capitar IT Group BV <info@capitar.com>
//
// This software is supplied under the terms of the MIT License, a
// copy of which should be located in the distribution where this
// file was obtained (LICENSE.txt).  A copy of the license may also be
// found online at https://opensource.org/licenses/MIT.
//

#include "../testing/nuts.h"
#include "url.h"

void
test_url_host(void)
{
	nng_url *url;

	NUTS_PASS(nng_url_parse(&url, "http://www.google.com"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_http_unix(void)
{
	nng_url *url;
	char     buf[64];

	NUTS_PASS(nng_url_parse(&url,
	    "http+unix://user@%2Ftmp%2FMyService.sock/"
	    "request?verbose=true#x"));
	NUTS_MATCH(nng_url_scheme(url), "http+unix");
	NUTS_MATCH(nng_url_hostname(url), "%2Ftmp%2FMyService.sock");
	NUTS_TRUE(nng_url_port(url) == 0);
	NUTS_MATCH(nng_url_path(url), "/request");
	NUTS_MATCH(nng_url_query(url), "verbose=true");
	NUTS_MATCH(nng_url_fragment(url), "x");
	NUTS_MATCH(nng_url_userinfo(url), "user");
	NUTS_TRUE(nng_url_sprintf(buf, sizeof(buf), url) ==
	    strlen(
	        "http+unix://%2Ftmp%2FMyService.sock/request?verbose=true#x"));
	NUTS_MATCH(
	    buf, "http+unix://%2Ftmp%2FMyService.sock/request?verbose=true#x");
	nng_url_free(url);

	NUTS_FAIL(nng_url_parse(&url, "http+unix://%2Ftmp%2Fnng-http.sock:0"),
	    NNG_EINVAL);
	NUTS_FAIL(
	    nng_url_parse(&url, "http+unix:///tmp/nng-http.sock"), NNG_EINVAL);
}

void
test_url_winpipe(void)
{
	nng_url *url;
	char     buf[64];

	NUTS_PASS(nng_url_parse(&url, "winpipe://nng-test"));
	NUTS_MATCH(nng_url_scheme(url), "winpipe");
	NUTS_MATCH(nng_url_path(url), "nng-test");
	NUTS_NULL(nng_url_hostname(url));
	NUTS_TRUE(nng_url_sprintf(buf, sizeof(buf), url) ==
	    strlen("winpipe://nng-test"));
	NUTS_MATCH(buf, "winpipe://nng-test");
	nng_url_free(url);
}

void
test_url_host_too_long(void)
{
	nng_url *url;
	char     buffer[512]; //

	memset(buffer, 0, sizeof(buffer));
	snprintf(buffer, sizeof(buffer), "http://");
	for (size_t i = strlen(buffer); i < sizeof(buffer) - 1; i++) {
		buffer[i] = 'a';
	}
	NUTS_FAIL(nng_url_parse(&url, buffer), NNG_EINVAL);
}

void
test_url_host_port(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "http://www.google.com:1234"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 1234);
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_host_port_path(void)
{
	nng_url *url;

	NUTS_PASS(nng_url_parse(&url, "http://www.google.com:1234/somewhere"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 1234);
	NUTS_MATCH(nng_url_path(url), "/somewhere");
	NUTS_NULL(nng_url_userinfo(url));
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	nng_url_free(url);
}

void
test_url_user_info(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(
	    &url, "http://garrett@www.google.com:1234/somewhere"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_userinfo(url), "garrett");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 1234);
	NUTS_MATCH(nng_url_path(url), "/somewhere");
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	nng_url_free(url);
}

void
test_url_path_query_param(void)
{
	nng_url *url;
	NUTS_PASS(
	    nng_url_parse(&url, "http://www.google.com/somewhere?result=yes"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/somewhere");
	NUTS_MATCH(nng_url_query(url), "result=yes");
	NUTS_NULL(nng_url_userinfo(url));
	NUTS_NULL(nng_url_fragment(url));
	nng_url_free(url);
}

void
test_url_query_param_anchor(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url,
	    "http://www.google.com/"
	    "somewhere?result=yes#chapter1"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/somewhere");
	NUTS_MATCH(nng_url_query(url), "result=yes");
	NUTS_MATCH(nng_url_fragment(url), "chapter1");
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_clone(void)
{
	nng_url *url;
	nng_url *src;
	NUTS_PASS(nng_url_parse(&src,
	    "http://www.google.com/"
	    "somewhere?result=yes#chapter1"));
	NUTS_ASSERT(src != NULL);
	NUTS_PASS(nng_url_clone(&url, src));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/somewhere");
	NUTS_MATCH(nng_url_query(url), "result=yes");
	NUTS_MATCH(nng_url_fragment(url), "chapter1");
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
	nng_url_free(src);
}

void
test_url_clone_long(void)
{
	nng_url *url;
	nng_url *src;
	char     raw[256];

	// Longer than NNG_MAXADDRLEN, so the parsed URL keeps a heap buffer.
	memset(raw, 'a', sizeof(raw) - 1);
	raw[sizeof(raw) - 1] = '\0';
	memcpy(raw, "http://example.com/", strlen("http://example.com/"));

	NUTS_PASS(nng_url_parse(&src, raw));
	NUTS_ASSERT(src != NULL);
	NUTS_PASS(nng_url_clone(&url, src));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "example.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), nng_url_path(src));
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
	nng_url_free(src);
}

void
test_url_clone_path_url(void)
{
	nng_url *url;
	nng_url *src;

	NUTS_PASS(nng_url_parse(&src, "winpipe://nng-test"));
	NUTS_PASS(nng_url_clone(&url, src));
	NUTS_MATCH(nng_url_scheme(url), "winpipe");
	NUTS_MATCH(nng_url_path(url), "nng-test");
	NUTS_NULL(nng_url_hostname(url));
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
	nng_url_free(src);
}

void
test_url_path_anchor(void)
{
	nng_url *url;
	NUTS_PASS(
	    nng_url_parse(&url, "http://www.google.com/somewhere#chapter2"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/somewhere");
	NUTS_MATCH(nng_url_fragment(url), "chapter2");
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_anchor(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "http://www.google.com#chapter3"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_fragment(url), "chapter3");
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_query_param(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "http://www.google.com?color=red"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.google.com");
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_query(url), "color=red");
	NUTS_ASSERT(url != NULL);
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_v6_host(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "http://[::1]"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "::1");
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_v6_host_port(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "http://[::1]:29"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "::1");
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_TRUE(nng_url_port(url) == 29);
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_v6_host_port_path(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "http://[::1]:29/bottles"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "::1");
	NUTS_MATCH(nng_url_path(url), "/bottles");
	NUTS_TRUE(nng_url_port(url) == 29);
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_tcp_port(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "tcp://:9876/"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "tcp");
	NUTS_MATCH(nng_url_hostname(url), "");
	NUTS_MATCH(nng_url_path(url), "/");
	NUTS_TRUE(nng_url_port(url) == 9876);
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_bare_ws(void)
{
	nng_url *url;

	NUTS_PASS(nng_url_parse(&url, "ws://"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "ws");
	NUTS_MATCH(nng_url_hostname(url), "");
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_NULL(nng_url_userinfo(url));
	nng_url_free(url);
}

void
test_url_ssh(void)
{
	nng_url *url;
	NUTS_PASS(nng_url_parse(&url, "ssh://user@host.example.com"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "ssh");
	NUTS_MATCH(nng_url_hostname(url), "host.example.com");
	NUTS_MATCH(nng_url_path(url), "");
	NUTS_TRUE(nng_url_port(url) == 22);
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	NUTS_MATCH(nng_url_userinfo(url), "user");
	nng_url_free(url);
}

void
test_url_bad_scheme(void)
{
	nng_url *url = NULL;
	NUTS_FAIL(nng_url_parse(&url, "www.google.com"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "http:www.google.com"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "://127.0.0.1:80"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "nosuch://bogus"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "tc://127.0.0.1:80"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "t://127.0.0.1:80"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "ht://example.com"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "w://example.com"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "tls://127.0.0.1:80"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "in://foo"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "http5://example.com"), NNG_ENOTSUP);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "tcp44://127.0.0.1:80"), NNG_ENOTSUP);
	NUTS_NULL(url);
}

void
test_url_ip_family_schemes(void)
{
	struct {
		const char *raw;
		const char *scheme;
		uint16_t    port;
	} cases[] = {
		{ "http4://example.com", "http4", 80 },
		{ "http6://example.com", "http6", 80 },
		{ "https4://example.com", "https4", 443 },
		{ "https6://example.com", "https6", 443 },
		{ "tcp4://127.0.0.1:8080", "tcp4", 8080 },
		{ "tcp6://[::1]:8080", "tcp6", 8080 },
		{ "tls+tcp4://127.0.0.1:8443", "tls+tcp4", 8443 },
		{ "tls+tcp6://[::1]:8443", "tls+tcp6", 8443 },
		{ "ws4://example.com", "ws4", 80 },
		{ "ws6://example.com", "ws6", 80 },
		{ "wss4://example.com", "wss4", 443 },
		{ "wss6://example.com", "wss6", 443 },
		{ "udp4://127.0.0.1:5000", "udp4", 5000 },
		{ "udp6://[::1]:5000", "udp6", 5000 },
		{ "dtls4://127.0.0.1:5443", "dtls4", 5443 },
		{ "dtls6://[::1]:5443", "dtls6", 5443 },
	};

	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		nng_url *url = NULL;
		NUTS_PASS(nng_url_parse(&url, cases[i].raw));
		NUTS_ASSERT(url != NULL);
		NUTS_MATCH(nng_url_scheme(url), cases[i].scheme);
		NUTS_TRUE(nng_url_port(url) == cases[i].port);
		nng_url_free(url);
	}
}

void
test_url_bad_ipv6(void)
{
	nng_url *url = NULL;
	NUTS_FAIL(nng_url_parse(&url, "http://[::1"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "http://[::1]bogus"), NNG_EINVAL);
	NUTS_NULL(url);
}

void
test_url_canonify(void)
{
	nng_url *url = NULL;
	NUTS_PASS(nng_url_parse(
	    &url, "http://www.EXAMPLE.com/bogus/.%2e/%7egarrett"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.example.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/~garrett");
	nng_url_free(url);
}

void
test_url_path_resolve(void)
{
	nng_url *url = NULL;
	NUTS_PASS(
	    nng_url_parse(&url, "http://www.x.com//abc/def/./x/..///./../y"));
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.x.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/abc/y");
	nng_url_free(url);
}

void
test_url_query_info_pass(void)
{
	nng_url *url = NULL;
	NUTS_PASS(
	    nng_url_parse(&url, "http://www.x.com/?/abc/def/./x/.././../y"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.x.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/");
	NUTS_MATCH(nng_url_query(url), "/abc/def/./x/.././../y");
	nng_url_free(url);
}

void
test_url_bad_utf8(void)
{
	nng_url *url = NULL;
	NUTS_FAIL(nng_url_parse(&url, "http://x.com/x%80x"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "http://x.com/x%c0%81"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "http://x.com/x%e0%80%a0"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(
	    nng_url_parse(&url, "http://x.com/x%f0%80%90%80"), NNG_EINVAL);
	NUTS_NULL(url);
	NUTS_FAIL(nng_url_parse(&url, "http://x.com/x%ed%a0%80"), NNG_EINVAL);
	NUTS_NULL(url);
}

void
test_url_good_utf8(void)
{
	nng_url *url = NULL;
	NUTS_PASS(nng_url_parse(&url, "http://www.x.com/%c2%a2_cents"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "www.x.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/\xc2\xa2_cents");
	nng_url_free(url);

	NUTS_PASS(
	    nng_url_parse(&url, "http://www.x.com/%ed%9f%bf%f0%90%80%80"));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_path(url), "/\xed\x9f\xbf\xf0\x90\x80\x80");
	nng_url_free(url);
}

void
test_url_missing_port(void)
{
	nng_url *url = NULL;
	NUTS_FAIL(
	    nng_url_parse(&url, "http://www.x.com:/something"), NNG_EINVAL);
}

void
test_url_unknown_service(void)
{
	nng_url *url = NULL;
	NUTS_FAIL(
	    nng_url_parse(&url, "http://www.x.com:nosuchservice"), NNG_EINVAL);
}

void
test_url_duplicate_userinfo(void)
{
	nng_url *url = NULL;
	NUTS_FAIL(
	    nng_url_parse(&url, "http://user@@user@www.x.com"), NNG_EINVAL);
}

void
test_url_decode(void)
{
	uint8_t out[16];
	size_t  len;

	out[3] = 'x';
	len    = nni_url_decode(out, "abc", 3);
	NUTS_TRUE(len == 3);
	NUTS_TRUE(memcmp(out, "abc", 3) == 0);
	NUTS_TRUE(out[3] == 'x');

	len = nni_url_decode(out, "x%00y", 3); // embedded NULL
	NUTS_TRUE(len == 3);
	NUTS_TRUE(memcmp(out, "x\x00y", 3) == 0);
	NUTS_TRUE(out[3] == 'x');

	len = nni_url_decode(out, "%3987", 3);
	NUTS_TRUE(len == 3);
	NUTS_TRUE(memcmp(out, "987", 3) == 0);
	NUTS_TRUE(out[3] == 'x');

	len = nni_url_decode(out, "78%39", 3);
	NUTS_TRUE(len == 3);
	NUTS_TRUE(memcmp(out, "789", 3) == 0);
	NUTS_TRUE(out[3] == 'x');

	len = nni_url_decode(out, "", 5);
	NUTS_TRUE(len == 0);
	NUTS_TRUE(memcmp(out, "789", 3) == 0);
	NUTS_TRUE(out[3] == 'x');

	len = nni_url_decode(out, "be", 2);
	NUTS_TRUE(len == 2);
	NUTS_TRUE(memcmp(out, "be9", 3) == 0);
	NUTS_TRUE(out[3] == 'x');

	len = nni_url_decode(out, "78%39", 2);
	NUTS_TRUE(len == (size_t) -1);

	len = nni_url_decode(out, "", 2);
	NUTS_TRUE(len == 0);

	len = nni_url_decode(out, "78%", 5);
	NUTS_TRUE(len == (size_t) -1);

	len = nni_url_decode(out, "78%xy", 5);
	NUTS_TRUE(len == (size_t) -1);

	len = nni_url_decode(out, "78%1$", 5);
	NUTS_TRUE(len == (size_t) -1);

	len = nni_url_decode(out, "%%20", 5);
	NUTS_TRUE(len == (size_t) -1);
}

void
test_url_huge(void)
{
	nng_url *url = NULL;
	char     huge1[8192];
	char     huge2[8192];
	char    *prefix = "http://example.com/";
	size_t   len;

	memset(huge1, 'a', sizeof huge1);
	huge1[sizeof(huge1) - 1] = '\0';       // terminate it
	memcpy(huge1, prefix, strlen(prefix)); // *NOT* including the \0

	NUTS_PASS(nng_url_parse(&url, huge1));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "example.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(
	    nng_url_path(url), huge1 + strlen(prefix) - 1); // -1 for '/'
	NUTS_NULL(nng_url_query(url));
	NUTS_NULL(nng_url_fragment(url));
	len = nng_url_sprintf(huge2, sizeof(huge2), url);
	NUTS_TRUE(len == strlen(huge1));
	NUTS_MATCH(huge2, huge1);
	nng_url_free(url);
}

void
test_url_huge_parts(void)
{
	nng_url *url = NULL;
	char     huge1[8800];
	char     huge2[8192];
	char    *prefix = "http://example.com/path";
	char    *frag   = "frag";
	size_t   len;

	memset(huge2, 'a', 4096);
	huge2[4096] = '\0';
	snprintf(huge1, sizeof(huge1), "%s?%s#%s", prefix, huge2, frag);

	NUTS_PASS(nng_url_parse(&url, huge1));
	NUTS_ASSERT(url != NULL);
	NUTS_MATCH(nng_url_scheme(url), "http");
	NUTS_MATCH(nng_url_hostname(url), "example.com");
	NUTS_TRUE(nng_url_port(url) == 80);
	NUTS_MATCH(nng_url_path(url), "/path");
	NUTS_MATCH(nng_url_query(url), huge2);
	NUTS_MATCH(nng_url_fragment(url), frag);
	len = nng_url_sprintf(huge2, sizeof(huge2), url);
	NUTS_TRUE(len == strlen(huge1));
	NUTS_MATCH(huge2, huge1);
	nng_url_free(url);
}

NUTS_TESTS = {
	{ "url host", test_url_host },
	{ "url http unix", test_url_http_unix },
	{ "url winpipe", test_url_winpipe },
	{ "url host too long", test_url_host_too_long },
	{ "url host port", test_url_host_port },
	{ "url host port path", test_url_host_port_path },
	{ "url user info", test_url_user_info },
	{ "url path query param", test_url_path_query_param },
	{ "url query param anchor", test_url_query_param_anchor },
	{ "url path anchor", test_url_path_anchor },
	{ "url anchor", test_url_anchor },
	{ "url query param", test_url_query_param },
	{ "url v6 host", test_url_v6_host },
	{ "url v6 host port", test_url_v6_host_port },
	{ "url v6 host port path", test_url_v6_host_port_path },
	{ "url tcp port", test_url_tcp_port },
	{ "url bare ws", test_url_bare_ws },
	{ "url clone", test_url_clone },
	{ "url clone long", test_url_clone_long },
	{ "url clone path url", test_url_clone_path_url },
	{ "url ssh", test_url_ssh },
	{ "url bad scheme", test_url_bad_scheme },
	{ "url ip family schemes", test_url_ip_family_schemes },
	{ "url bad v6", test_url_bad_ipv6 },
	{ "url canonify", test_url_canonify },
	{ "url path resolve", test_url_path_resolve },
	{ "url query info pass", test_url_query_info_pass },
	{ "url missing port", test_url_missing_port },
	{ "url unknown service", test_url_unknown_service },
	{ "url duplicate userinfo", test_url_duplicate_userinfo },
	{ "url bad utf8", test_url_bad_utf8 },
	{ "url good utf8", test_url_good_utf8 },
	{ "url decode", test_url_decode },
	{ "url huge", test_url_huge },
	{ "url huge parts", test_url_huge_parts },
	{ NULL, NULL },
};
