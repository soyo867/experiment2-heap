CC      ?= gcc
CFLAGS  ?= -O0 -g -no-pie -fno-stack-protector -z noexecstack -Wall
TARGET   = cloudnote

all: $(TARGET)

$(TARGET): note.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)

.PHONY: all clean
