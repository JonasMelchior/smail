# smail — build relay and client.  make / make debug / make clean
CC      ?= cc
CFLAGS  ?= -O2
CFLAGS  += -std=c11 -D_GNU_SOURCE -Wall -Wextra -Werror -Isrc -Ibuild \
           -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIE
LDFLAGS += -pie -Wl,-z,relro,-z,now
PKGS     = openssl libtasn1 librnp
CFLAGS  += $(shell pkg-config --cflags $(PKGS) libcurl)
LIBS     = $(shell pkg-config --libs $(PKGS))
CURL     = $(shell pkg-config --libs libcurl)

COMMON = build/wire.o build/pgp.o build/common.o build/smail_asn1.o

all: build/smail-relay build/smail

debug: CFLAGS = -O0 -g -fsanitize=address,undefined
debug: LDFLAGS = -fsanitize=address,undefined
debug: all

build/smail_asn1.c: src/smail.asn | build
	asn1Parser -o $@ $< >/dev/null

build/smail_asn1.o: build/smail_asn1.c
	$(CC) $(CFLAGS) -Wno-error -c -o $@ $<

build/%.o: src/%.c src/smail.h | build
	$(CC) $(CFLAGS) -c -o $@ $<

build/smail-relay: build/relay.o $(COMMON)
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS)

build/smail: build/client.o $(COMMON)
	$(CC) $(LDFLAGS) -o $@ $^ $(LIBS) $(CURL)

build:
	mkdir -p build

clean:
	rm -rf build

.PHONY: all debug clean

build/attack: tests/attack.c $(COMMON)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LIBS)

test: all build/attack
	tests/e2e.sh
	tests/attack.sh

.PHONY: test
