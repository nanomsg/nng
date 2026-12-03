//
// Copyright 2024 Staysail Systems, Inc. <info@staysail.tech>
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

#include "base64.h"

#include <acutest.h>

typedef struct {
	char *decoded;
	char *encoded;
} test_case;

static test_case cases[] = {
	{ "", "" },
	{ "f", "Zg==" },
	{ "fo", "Zm8=" },
	{ "foo", "Zm9v" },
	{ "foob", "Zm9vYg==" },
	{ "fooba", "Zm9vYmE=" },
	{ "foobar", "Zm9vYmFy" },
	{ NULL, NULL },
};

void
test_encode(void)
{
	int   i;
	void *dec;

	for (i = 0; (dec = cases[i].decoded) != NULL; i++) {
		char buf[1024];
		char name[8];
		int  rv;

		(void) snprintf(name, sizeof(name), "%d", i);
		TEST_CASE(name);
		rv = (int) nni_base64_encode(dec, strlen(dec), buf, 1024);
		TEST_CHECK(rv >= 0);
		TEST_CHECK(rv == (int) strlen(cases[i].encoded));
		buf[rv] = 0;
		TEST_CHECK(strcmp(buf, cases[i].encoded) == 0);
	}
}

void
test_decode(void)
{
	int   i;
	void *enc;

	for (i = 0; (enc = cases[i].encoded) != NULL; i++) {
		char   buf[1024];
		char   name[8];
		size_t sz;

		(void) snprintf(name, sizeof(name), "%d", i);
		TEST_CASE(name);

		sz = nni_base64_decode(enc, strlen(enc), (void *) buf, 1024);
		TEST_CHECK(sz != (size_t) -1);
		TEST_CHECK(sz == strlen(cases[i].decoded));
		buf[sz] = 0;
		TEST_CHECK(strcmp(buf, cases[i].decoded) == 0);
	}
}

void
test_decode_non_ascii(void)
{
	for (int ch = 0x80; ch <= 0xff; ch++) {
		char    input[] = "Zm9v?Zm8=";
		uint8_t output[16];
		char    name[8];

		(void) snprintf(name, sizeof(name), "0x%02x", ch);
		TEST_CASE(name);
		input[4] = (char) ch;
		TEST_CHECK(nni_base64_decode(
		               input + 4, 1, output, sizeof(output)) == 0);
		TEST_CHECK(nni_base64_decode(input, strlen(input), output,
		               sizeof(output)) == 3);
		TEST_CHECK(memcmp(output, "foo", 3) == 0);
	}
}

void
test_overflow(void)
{
	char tmp[1024];
	for (int i = 1; cases[i].decoded != NULL; i++) {
		void *enc = cases[i].encoded;
		void *dec = cases[i].decoded;
		void *buf = tmp;

		char name[8];
		(void) snprintf(name, sizeof(name), "%d", i);
		TEST_CASE(name);

		TEST_CHECK(nni_base64_encode(dec, strlen(dec), buf,
		               strlen(enc) - 1) == (size_t) -1);
		TEST_CHECK(nni_base64_encode(dec, strlen(dec), buf, 0) ==
		    (size_t) -1);

		TEST_CHECK(nni_base64_decode(enc, strlen(enc), buf,
		               strlen(dec) - 1) == (size_t) -1);
		TEST_CHECK(nni_base64_encode(enc, strlen(enc), buf, 0) ==
		    (size_t) -1);
	}
}

TEST_LIST = {
	{ "encode", test_encode },
	{ "decode", test_decode },
	{ "decode_non_ascii", test_decode_non_ascii },
	{ "overflow", test_overflow },
	{ NULL, NULL },
};
