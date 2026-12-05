# Merkle Tree Guard - core (sha256 + merkle)
#
# Portable GNU-make syntax; works as mingw32-make on Windows.
#   make            - build the core object files
#   make test       - build and run both test programs
#   make clean      - remove objects and test binaries
#
# CFLAGS can be overridden on the command line, e.g.:
#   make test CFLAGS="-std=c99 -Wall -Wextra -Wpedantic -g -fsanitize=address,undefined"

CC       = gcc
CFLAGS  ?= -std=c99 -Wall -Wextra -Wpedantic
CPPFLAGS = -Isrc

OBJS    = sha256.o merkle.o
TESTS   = test_sha256.exe test_merkle.exe

.PHONY: all test clean

all: $(OBJS)

sha256.o: src/sha256.c src/sha256.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/sha256.c -o sha256.o

merkle.o: src/merkle.c src/merkle.h src/sha256.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/merkle.c -o merkle.o

# test depends on clean so that an overridden CFLAGS (e.g. adding
# sanitizers) always triggers a full recompile instead of reusing
# objects built with different flags.
test: clean
	$(CC) $(CPPFLAGS) $(CFLAGS) src/sha256.c tests/test_sha256.c -o test_sha256.exe
	$(CC) $(CPPFLAGS) $(CFLAGS) src/sha256.c src/merkle.c tests/test_merkle.c -o test_merkle.exe
	./test_sha256.exe
	./test_merkle.exe

clean:
	rm -f $(OBJS) $(TESTS)
