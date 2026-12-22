# SPDX-License-Identifier: GPL-3.0-or-later
CC ?= cc
PREFIX ?= /usr/local
PKGS = ncursesw opus openssl
CPPFLAGS += -D_GNU_SOURCE -Isrc $(shell pkg-config --cflags $(PKGS))
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic -MMD -MP
LDLIBS += $(shell pkg-config --libs $(PKGS)) -lm -lresolv

OBJ = src/main.o src/config.o src/setup.o src/client.o src/monitor.o src/ui.o src/demo.o \
      src/tc/vad.o src/tc/refcrypto.o src/tc/pki.o src/tc/tls.o src/tc/srv.o

.PHONY: all clean install test
all: tx-mon

tx-mon: $(OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

install: tx-mon
	install -Dm755 tx-mon $(DESTDIR)$(PREFIX)/bin/tx-mon
	install -Dm644 tx-mon.conf.example $(DESTDIR)$(PREFIX)/share/tx-mon/tx-mon.conf.example
	install -Dm644 LICENSE $(DESTDIR)$(PREFIX)/share/doc/tx-mon/LICENSE
	install -Dm644 AUTHORS $(DESTDIR)$(PREFIX)/share/doc/tx-mon/AUTHORS

clean:
	$(RM) tx-mon $(OBJ) $(OBJ:.o=.d) tests/test tests/test.o tests/test.d

-include $(OBJ:.o=.d) tests/test.d

tests/test: tests/test.o src/config.o src/monitor.o src/demo.o src/tc/vad.o
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test: tx-mon tests/test
	./tests/test
	python3 -B tests/setup.py
	./tx-mon --help >/dev/null
	! ./tx-mon --demo --plain 0 2>/dev/null
	! ./tx-mon --demo --plain --ceiling nan 8 2>/dev/null

.PHONY: interop
interop: tx-mon
	python3 -B tests/interop.py
