/*
 * NoteVault v1.0 —— 软件系统与安全实验 2B 自建 CTF 题
 *
 * 题型：菜单式堆题（heap note），漏洞为 UAF，利用链为 Large Bin Attack。
 *
 * 题目设定：
 *   程序维护一个“笔记仓库”，并把 VIP 积分放在全局变量 vip_score 中。
 *   当 vip_score >= 0x10000 时视为通过 VIP 校验，程序会打印 flag.txt 的内容。
 *   程序自身从不给 vip_score 赋值，正常玩法无法拿到 flag。
 *
 * 漏洞（故意保留，用于教学）：
 *   1) delete_note() 只调用 free()，既不清空 notes[idx].ptr，也没有 in-use 标志，
 *      于是 note 被释放后仍可用 edit/show 读写其数据区（Use-After-Free）；
 *   2) edit_note() 允许把长度不超过原始 size 的任意内容写进（可能已被 free 的）chunk，
 *      因此可以改写落入 large bin 的 chunk 的 fd/bk/fd_nextsize/bk_nextsize。
 *   利用这两个漏洞即可完成 glibc 2.35 的 Large Bin Attack：
 *   把 p2 的 chunk 地址写到 vip_score 上（大数值写），从而通过 VIP 校验。
 *
 * 应急简化（如时间不足）：保留 add/edit/show/delete 与 vip_score 判定即可，
 * 本题已经是最小可复现设计。
 *
 * 编译（必须 -no-pie，保证 vip_score 在固定地址；-O0/-g 便于调试）：
 *   gcc -g -O0 -no-pie -fno-stack-protector -Wno-unused-result \
 *       -o challenge challenge.c
 *
 * 运行：./challenge  （当前目录需要存在 flag.txt）
 *
 * 说明：本题为课程实验自建题，flag.txt 内容由出题人指定，仅用于演示利用效果。
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_NOTES       16
#define MAX_NOTE_SIZE   0x500UL
#define VIP_THRESHOLD   0x10000UL

typedef struct {
    unsigned long size;   /* 申请时记录的 size，free 后不清零 */
    char         *ptr;    /* 数据区指针，free 后不清零 -> UAF */
} note_t;

static note_t notes[MAX_NOTES];

/*
 * 攻击目标：VIP 积分。
 * volatile 防止编译器把它优化成立即数；放在 .bss 中，-no-pie 下地址固定。
 * 程序里没有任何合法途径写它，只能通过堆漏洞覆盖。
 */
volatile unsigned long vip_score = 0;

static void init(void)
{
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
}

static void banner(void)
{
    puts("");
    puts("=================================================================");
    puts(" NoteVault v1.0 - a small heap note manager");
    puts(" Reach VIP score >= 0x10000 to unlock the hidden flag.");
    puts("=================================================================");
}

static void menu(void)
{
    puts("");
    puts("========= NoteVault v1.0 =========");
    puts("[1] add note");
    puts("[2] edit note");
    puts("[3] delete note");
    puts("[4] show note");
    puts("[5] vip center");
    puts("[6] exit");
    printf("> ");
}

/* 从 stdin 读一行（不含换行），返回长度；EOF 返回 -1 */
static int read_line(char *buf, size_t n)
{
    size_t i = 0;
    char c;

    while (i + 1 < n) {
        ssize_t r = read(0, &c, 1);
        if (r <= 0) {
            if (i == 0)
                return -1;
            break;
        }
        if (c == '\n')
            break;
        buf[i++] = c;
    }
    buf[i] = '\0';
    return (int)i;
}

static unsigned long read_ulong(void)
{
    char buf[64];

    if (read_line(buf, sizeof(buf)) < 0) {
        puts("bye");
        exit(0);
    }
    return strtoul(buf, NULL, 10);
}

/* 精确读取 n 个字节，二进制安全（用于写 chunk 内容） */
static void read_exact(char *dst, size_t n)
{
    size_t got = 0;

    while (got < n) {
        ssize_t r = read(0, dst + got, n - got);
        if (r <= 0) {
            puts("bye");
            exit(0);
        }
        got += (size_t)r;
    }
}

static void print_flag_and_exit(void)
{
    FILE *fp;
    char flag[256] = {0};

    fp = fopen("flag.txt", "r");
    if (fp == NULL) {
        puts("[-] cannot open flag.txt (please run in the challenge directory)");
        exit(1);
    }
    if (fgets(flag, sizeof(flag), fp) != NULL)
        printf("[+] flag: %s\n", flag);
    fclose(fp);
    exit(0);
}

/* 每次菜单操作后检查一次 VIP 积分：这就是“win”判定 */
static void check_vip(void)
{
    if ((unsigned long)vip_score >= VIP_THRESHOLD) {
        printf("\n[+] VIP check passed! vip_score = %lu (0x%lx) >= 0x%lx\n",
               (unsigned long)vip_score, (unsigned long)vip_score,
               (unsigned long)VIP_THRESHOLD);
        puts("[+] You are our VIP now. Here is the flag:");
        fflush(stdout);
        print_flag_and_exit();
    }
}

static void add_note(void)
{
    unsigned long idx, size, len;
    char *ptr;

    printf("index: ");
    idx = read_ulong();
    if (idx >= MAX_NOTES) {
        puts("[-] invalid index");
        return;
    }
    if (notes[idx].ptr != NULL) {
        puts("[-] index already used");
        return;
    }
    printf("size: ");
    size = read_ulong();
    if (size == 0 || size > MAX_NOTE_SIZE) {
        puts("[-] invalid size");
        return;
    }
    ptr = (char *)malloc(size);
    if (ptr == NULL) {
        puts("[-] malloc failed");
        return;
    }
    notes[idx].size = size;
    notes[idx].ptr = ptr;

    printf("content len: ");
    len = read_ulong();
    if (len > size)
        len = size;
    printf("content: ");
    read_exact(ptr, len);
    puts("[+] note added");
}

static void edit_note(void)
{
    unsigned long idx, len;

    printf("index: ");
    idx = read_ulong();
    if (idx >= MAX_NOTES || notes[idx].ptr == NULL) {
        puts("[-] invalid index");
        return;
    }
    /* 漏洞：没有校验该 note 是否仍然有效（可能已被 free） */
    printf("new content len: ");
    len = read_ulong();
    if (len > notes[idx].size)
        len = notes[idx].size;
    printf("new content: ");
    read_exact(notes[idx].ptr, len);
    puts("[+] note edited");
}

static void delete_note(void)
{
    unsigned long idx;

    printf("index: ");
    idx = read_ulong();
    if (idx >= MAX_NOTES || notes[idx].ptr == NULL) {
        puts("[-] invalid index");
        return;
    }
    /* 漏洞：free 之后既不清空 ptr，也没有 in-use 标记 -> UAF */
    free(notes[idx].ptr);
    puts("[+] note deleted");
}

static void show_note(void)
{
    unsigned long idx, size, off;
    unsigned char *p;
    unsigned long j;

    printf("index: ");
    idx = read_ulong();
    if (idx >= MAX_NOTES || notes[idx].ptr == NULL) {
        puts("[-] invalid index");
        return;
    }
    /* 漏洞：可以读取已经 free 的 chunk（UAF read，可泄露 libc / heap 地址） */
    size = notes[idx].size;
    p = (unsigned char *)notes[idx].ptr;
    printf("note[%lu] size=%lu\n", idx, size);
    for (off = 0; off < size; off += 16) {
        printf("%04lx: ", off);
        for (j = 0; j < 16 && off + j < size; j++)
            printf("%02x ", p[off + j]);
        printf("\n");
    }
}

static void vip_center(void)
{
    printf("[*] vip_score = %lu (0x%lx)\n", (unsigned long)vip_score,
           (unsigned long)vip_score);
    printf("[*] threshold = %lu (0x%lx)\n", (unsigned long)VIP_THRESHOLD,
           (unsigned long)VIP_THRESHOLD);
    check_vip();
}

int main(void)
{
    init();
    banner();

    while (1) {
        menu();
        unsigned long choice = read_ulong();
        switch (choice) {
        case 1:
            add_note();
            break;
        case 2:
            edit_note();
            break;
        case 3:
            delete_note();
            break;
        case 4:
            show_note();
            break;
        case 5:
            vip_center();
            break;
        case 6:
            puts("bye");
            return 0;
        default:
            puts("[-] invalid choice");
            break;
        }
        check_vip();
    }
}
