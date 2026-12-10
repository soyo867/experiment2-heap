CC      = gcc
CFLAGS  = -O0 -g -no-pie -fno-stack-protector -z noexecstack
BIN     = fastpad
SRC     = fastpad.c

all: $(BIN)

$(BIN): $(SRC)
	$(CC) $(CFLAGS) -o $(BIN) $(SRC)

# reference libc of the build machine (Ubuntu 22.04, glibc 2.35); the exploit
# uses it to resolve system() from the leaked printf@GOT value
libc.so.6:
	cp /lib/x86_64-linux-gnu/libc.so.6 ./libc.so.6

clean:
	rm -f $(BIN)

.PHONY: all clean
