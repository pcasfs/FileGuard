CC ?= cc
CFLAGS ?= -O2 -g
WARN = -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wpedantic -Iinclude
SRC = $(wildcard src/*.c)
fileguard: $(SRC) include/fg.h
	$(CC) $(CFLAGS) $(WARN) $(SRC) -o $@ -lcrypto
.run-race-driver: $(SRC) include/fg.h tests/scan_race.c
	$(CC) $(CFLAGS) $(WARN) $(SRC) tests/scan_race.c -Wl,--wrap=read -o $@ -lcrypto
.run-state-driver: $(SRC) include/fg.h tests/state_commit.c
	$(CC) $(CFLAGS) $(WARN) $(SRC) tests/state_commit.c -Wl,--wrap=rename -o $@ -lcrypto
test: fileguard .run-race-driver .run-state-driver
	bash tests/test.sh
	bash tests/state_commit.sh
asan: .run-race-driver
	$(CC) $(WARN) -g -O1 -no-pie -fsanitize=address,undefined $(SRC) -o fileguard-asan -lcrypto
	FG=$(CURDIR)/fileguard-asan bash tests/test.sh
clean:
	$(RM) fileguard fileguard-asan .run-semantic .run-race-driver .run-state-driver
.PHONY: clean test asan

bench: fileguard
	$(CC) $(CFLAGS) $(WARN) tests/semantic.c src/policy.c src/state.c -o .run-semantic -lcrypto
	./.run-semantic
	python3 scripts/benchmark.py
.PHONY: bench
