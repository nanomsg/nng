#
# Copyright 2021 Staysail Systems, Inc. <info@staysail.tech>
#
# This software is supplied under the terms of the MIT License, a
# copy of which should be located in the distribution where this
# file was obtained (LICENSE.txt).  A copy of the license may also be
# found online at https://opensource.org/licenses/MIT.
#

#  Build performance tests.

nng_directory(perf)

# nngbench is always built.  It uses only the public API (nng_private
# supplies just the NNG_HAVE_* protocol defines), so it can also be
# built against other library versions to compare them.
add_executable (nngbench nngbench.c)
target_link_libraries (nngbench nng nng_private)
if (WIN32)
    target_link_libraries (nngbench ws2_32) # rawtcp baseline
endif ()

if (NNG_TESTS)
     macro (add_nng_perf NAME)
        add_executable (${NAME} perf.c)
        target_link_libraries (${NAME} nng nng_private)
    endmacro (add_nng_perf)

    add_nng_perf(remote_lat)
    add_nng_perf(local_lat)
    add_nng_perf(local_thr)
    add_nng_perf(remote_thr)
    add_nng_perf(inproc_thr)
    add_nng_perf(inproc_lat)

    add_test (NAME nng.inproc_lat COMMAND inproc_lat 64 10000)
    set_tests_properties (nng.inproc_lat PROPERTIES TIMEOUT 30)

    add_test (NAME nng.inproc_thr COMMAND inproc_thr 1400 10000)
    set_tests_properties (nng.inproc_thr PROPERTIES TIMEOUT 30)

    add_executable (pubdrop pubdrop.c)
    target_link_libraries(pubdrop nng nng_private)

    # Short smoke run: validates delivery (no loss on lossless
    # protocols, no reordering) rather than measuring performance.
    add_test (NAME nng.nngbench COMMAND nngbench --duration 50 --size 64,20000 --quiet)
    set_tests_properties (nng.nngbench PROPERTIES TIMEOUT 120)
endif ()
