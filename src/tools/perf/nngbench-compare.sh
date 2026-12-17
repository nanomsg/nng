#!/bin/sh
#
# Copyright 2026 Staysail Systems, Inc. <info@staysail.tech>
#
# This software is supplied under the terms of the MIT License, a
# copy of which should be located in the distribution where this
# file was obtained (LICENSE.txt).  A copy of the license may also be
# found online at https://opensource.org/licenses/MIT.
#

# nngbench-compare.sh - build two revisions of nng and compare their
# throughput with nngbench.
#
# Usage: nngbench-compare.sh [-o DIR] [-r ROUNDS] BASE [NEW] [-- ARGS...]
#
#   BASE    git revision to compare against (e.g. main, v1.12.4)
#   NEW     git revision to test; default is the current working tree,
#           including uncommitted changes
#   -o DIR  work directory (default: ./nngbench-compare)
#   -r N    run each build N times, alternating, and keep the best
#           result for each row (default: 3)
#   ARGS    passed to nngbench, e.g. -- -p pubsub -t tcp --peers 4
#
# Both libraries are built in Release mode with default options.  The
# same nngbench.c (from this checkout) is compiled against each, so the
# only difference between the runs is the library.  POSIX only.

set -e

usage() {
	sed -n '/^# Usage:/,/POSIX only/s/^# \{0,1\}//p' "$0"
	exit 2
}

workdir=./nngbench-compare
rounds=3
while getopts "o:r:h" opt; do
	case $opt in
	o) workdir=$OPTARG ;;
	r) rounds=$OPTARG ;;
	*) usage ;;
	esac
done
shift $((OPTIND - 1))
[ $# -ge 1 ] || usage
base=$1
shift
new=
if [ $# -ge 1 ] && [ "$1" != "--" ]; then
	new=$1
	shift
fi
[ "${1:-}" = "--" ] && shift

srcdir=$(cd "$(dirname "$0")/../../.." && pwd)
bench_src="$srcdir/src/tools/perf/nngbench.c"
mkdir -p "$workdir"
workdir=$(cd "$workdir" && pwd)
cc=${CC:-cc}
jobs=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)

if command -v ninja >/dev/null 2>&1; then
	gen="-G Ninja"
else
	gen=
fi

# Protocols are all enabled in a default build.
defs="-DNNG_HAVE_PAIR0 -DNNG_HAVE_PAIR1 -DNNG_HAVE_PUSH0 -DNNG_HAVE_PULL0
-DNNG_HAVE_PUB0 -DNNG_HAVE_SUB0 -DNNG_HAVE_BUS0 -DNNG_HAVE_REQ0
-DNNG_HAVE_REP0 -DNNG_HAVE_SURVEYOR0 -DNNG_HAVE_RESPONDENT0"

# build NAME SRC: build libnng from SRC and nngbench against it.
build() {
	name=$1
	src=$2
	bld="$workdir/build-$name"
	echo "==> building $name from $src"
	# shellcheck disable=SC2086
	cmake -S "$src" -B "$bld" $gen -DCMAKE_BUILD_TYPE=Release \
	    -DNNG_TESTS=OFF -DNNG_TOOLS=OFF >"$workdir/cmake-$name.log"
	cmake --build "$bld" --target nng -j "$jobs" \
	    >"$workdir/build-$name.log"
	# shellcheck disable=SC2086
	$cc -O2 $defs -I"$src/include" "$bench_src" "$bld/libnng.a" \
	    -lpthread -o "$workdir/nngbench-$name"
}

# checkout NAME REV: check out REV into a worktree under the work dir.
checkout() {
	dir="$workdir/src-$1"
	if [ -d "$dir" ]; then
		git -C "$srcdir" worktree remove --force "$dir"
	fi
	git -C "$srcdir" worktree add --detach -q "$dir" "$2"
	echo "$dir"
}

base_src=$(checkout base "$base")
build base "$base_src"
base_desc="$base ($(git -C "$base_src" rev-parse --short HEAD))"

if [ -n "$new" ]; then
	new_src=$(checkout new "$new")
	new_desc="$new ($(git -C "$new_src" rev-parse --short HEAD))"
else
	new_src=$srcdir
	new_desc="working tree ($(git -C "$srcdir" rev-parse --short HEAD)"
	if ! git -C "$srcdir" diff --quiet HEAD -- src include; then
		new_desc="$new_desc + local changes"
	fi
	new_desc="$new_desc)"
fi
build new "$new_src"

: >"$workdir/base.csv"
: >"$workdir/new.csv"
i=1
while [ "$i" -le "$rounds" ]; do
	for which in base new; do
		echo "==> round $i/$rounds: $which"
		"$workdir/nngbench-$which" --label "$which" --quiet \
		    --csv "$workdir/round.csv" "$@" || true
		cat "$workdir/round.csv" >>"$workdir/$which.csv"
	done
	i=$((i + 1))
done
rm -f "$workdir/round.csv"

{
	echo "nngbench comparison"
	echo "  host:  $(uname -srm), $jobs CPUs"
	echo "  A:     $base_desc"
	echo "  B:     $new_desc"
	echo "  args:  ${*:-(defaults)}"
	echo
	"$workdir/nngbench-new" --compare "$workdir/base.csv" "$workdir/new.csv"
} | tee "$workdir/summary.txt"

for d in "$workdir/src-base" "$workdir/src-new"; do
	if [ -d "$d" ]; then
		git -C "$srcdir" worktree remove --force "$d"
	fi
done
echo
echo "Results: $workdir/summary.txt, base.csv, new.csv"
