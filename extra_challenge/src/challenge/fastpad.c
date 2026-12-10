/*
 * FastPad v1.0 -- a tiny note manager (original heap CTF challenge for exp 2B)
 *
 * Build (Partial RELRO, non-PIE, no canary, NX, debug info kept):
 *   gcc -O0 -g -no-pie -fno-stack-protector -z noexecstack -o fastpad fastpad.c
 *
 * Vulnerability (intentional): delete_note() frees notes[idx] but never
 * clears notes[idx].  The menu therefore allows the same chunk to be freed
 * more than once (double free).  Combined with the tcache (glibc 2.35) the
 * intended solution is a fastbin dup: first fill the 0x70 tcache bin with
 * seven chunks, then double free a pair into the fastbin.  The dup chunks
 * later get stashed back into the tcache by _int_malloc(), giving a duplicate
 * allocation that lets the tcache chain be poisoned (safe-linking aware)
 * towards the global note table in .bss.  From there the program's own
 * menu turns into an arbitrary read/write primitive, used to leak the libc
 * base out of the GOT (Partial RELRO) and to overwrite free@GOT with system.
 */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>

#define MAX_NOTES 32
#define MAX_SIZE  0x200

/* note table: 32 pointers, 16-byte aligned so a poisoned tcache entry can
 * point at it (tcache_get only checks alignment) */
void *notes[MAX_NOTES] __attribute__((aligned(16)));
size_t sizes[MAX_NOTES];

static long read_int(void)
{
    char buf[32];
    size_t i = 0;
    char c;

    while (i < sizeof(buf) - 1) {
        if (read(0, &c, 1) != 1)
            break;
        if (c == '\n')
            break;
        buf[i++] = c;
    }
    buf[i] = '\0';
    return atol(buf);
}

static void readn(void *dst, size_t n)
{
    size_t got = 0;

    while (got < n) {
        ssize_t r = read(0, (char *)dst + got, n - got);
        if (r <= 0)
            break;
        got += (size_t)r;
    }
}

static void print_menu(void)
{
    printf("\n===== FastPad v1.0 =====\n"
           " 1. create note\n"
           " 2. edit note\n"
           " 3. show note\n"
           " 4. delete note\n"
           " 5. exit\n"
           "> ");
}

static void create_note(void)
{
    long idx, sz;

    printf("index: ");
    idx = read_int();
    if (idx < 0 || idx >= MAX_NOTES || notes[idx] != NULL) {
        puts("[-] bad index");
        return;
    }
    printf("size: ");
    sz = read_int();
    if (sz <= 0 || sz > MAX_SIZE) {
        puts("[-] bad size");
        return;
    }
    notes[idx] = malloc((size_t)sz);
    if (notes[idx] == NULL) {
        puts("[-] out of memory");
        return;
    }
    sizes[idx] = (size_t)sz;
    printf("[+] note %ld @ %p (%ld bytes)\n", idx, notes[idx], sz);
    printf("content: ");
    readn(notes[idx], (size_t)sz);
    printf("[+] done\n");
}

static void edit_note(void)
{
    long idx, len;

    printf("index: ");
    idx = read_int();
    if (idx < 0 || idx >= MAX_NOTES || notes[idx] == NULL) {
        puts("[-] bad index");
        return;
    }
    printf("length: ");
    len = read_int();
    if (len <= 0 || len > (long)sizes[idx])
        len = (long)sizes[idx];
    printf("content: ");
    readn(notes[idx], (size_t)len);
    printf("[+] done\n");
}

static void show_note(void)
{
    long idx;

    printf("index: ");
    idx = read_int();
    if (idx < 0 || idx >= MAX_NOTES || notes[idx] == NULL) {
        puts("[-] bad index");
        return;
    }
    printf("[+] note %ld (%lu bytes):\n", idx, (unsigned long)sizes[idx]);
    write(1, notes[idx], sizes[idx]);
    write(1, "\n", 1);
}

static void delete_note(void)
{
    long idx;

    printf("index: ");
    idx = read_int();
    if (idx < 0 || idx >= MAX_NOTES || notes[idx] == NULL) {
        puts("[-] bad index");
        return;
    }
    free(notes[idx]);
    /* BUG: notes[idx] is not reset to NULL, so the chunk can be freed twice */
    printf("[+] note %ld deleted\n", idx);
}

int main(void)
{
    long choice;

    setbuf(stdout, NULL);
    setbuf(stdin, NULL);

    printf("====================================\n"
           " FastPad v1.0 - keep your tiny notes\n"
           "====================================\n");

    for (;;) {
        print_menu();
        choice = read_int();
        switch (choice) {
        case 1: create_note(); break;
        case 2: edit_note();   break;
        case 3: show_note();   break;
        case 4: delete_note(); break;
        case 5:
            puts("[+] bye");
            return 0;
        default:
            puts("[-] unknown command");
            break;
        }
    }
}
