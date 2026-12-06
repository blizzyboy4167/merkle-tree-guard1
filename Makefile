# Merkle Tree Guard - core + integrity (sha256, merkle, integrity)
#
# Portable GNU-make syntax; works as mingw32-make on Windows.
#   make            - build the object files
#   make test       - build and run the test programs
#   make clean      - remove objects and test binaries
#
# CFLAGS can be overridden on the command line, e.g.:
#   make test CFLAGS="-std=c99 -Wall -Wextra -Wpedantic -g -fsanitize=address,undefined"

CC       = gcc
CFLAGS  ?= -std=c99 -Wall -Wextra -Wpedantic
CPPFLAGS = -Isrc

OBJS    = sha256.o merkle.o integrity.o json.o
TESTS   = test_sha256.exe test_merkle.exe test_integrity.exe
MTGUARD = build/mtguard.exe

.PHONY: all test clean

all: $(OBJS) $(MTGUARD)

build:
	mkdir -p build

$(MTGUARD): src/main.c $(OBJS) | build
	$(CC) $(CPPFLAGS) $(CFLAGS) $(OBJS) src/main.c -o $(MTGUARD)

sha256.o: src/sha256.c src/sha256.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/sha256.c -o sha256.o

merkle.o: src/merkle.c src/merkle.h src/sha256.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/merkle.c -o merkle.o

json.o: src/json.c src/json.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/json.c -o json.o

integrity.o: src/integrity.c src/integrity.h src/json.h src/merkle.h src/sha256.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -c src/integrity.c -o integrity.o

# test depends on clean so that an overridden CFLAGS (e.g. adding
# sanitizers) always triggers a full recompile instead of reusing
# objects built with different flags.
test: clean
	$(CC) $(CPPFLAGS) $(CFLAGS) src/sha256.c tests/test_sha256.c -o test_sha256.exe
	$(CC) $(CPPFLAGS) $(CFLAGS) src/sha256.c src/merkle.c tests/test_merkle.c -o test_merkle.exe
	$(CC) $(CPPFLAGS) $(CFLAGS) src/sha256.c src/merkle.c src/integrity.c src/json.c tests/test_integrity.c -o test_integrity.exe
	./test_sha256.exe
	./test_merkle.exe
	./test_integrity.exe

clean:
	rm -f $(OBJS) $(TESTS)
	rm -rf build
