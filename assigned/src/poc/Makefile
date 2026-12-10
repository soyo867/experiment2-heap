# 复现 A：how2heap 2.35 large bin attack PoC
CC      = gcc
CFLAGS  = -g -O0 -Wall -Wextra -Wno-unused-result
TARGETS = large_bin_attack large_bin_attack_mitigation unsorted_bin_attack_blocked

.PHONY: all clean
all: $(TARGETS)

large_bin_attack: large_bin_attack.c
	$(CC) $(CFLAGS) -o $@ $<

large_bin_attack_mitigation: large_bin_attack_mitigation.c
	$(CC) $(CFLAGS) -o $@ $<

unsorted_bin_attack_blocked: unsorted_bin_attack_blocked.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGETS)
