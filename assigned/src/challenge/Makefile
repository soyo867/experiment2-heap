# 复现 B：自建 CTF 题 NoteVault（Large Bin Attack 利用）
# 注意：必须 -no-pie 才能让全局变量 vip_score 的地址固定；
#       -O0 且源码中 vip_score 为 volatile，保证 win 判定读取的是内存中的真实值。
CC      = gcc
CFLAGS  = -g -O0 -no-pie -fno-stack-protector -Wno-unused-result -Wall
TARGET  = challenge

.PHONY: all clean
all: $(TARGET)

$(TARGET): challenge.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGET)

# 注意：flag.txt 与二进制放在同一目录，题目从当前工作目录读取 flag.txt
