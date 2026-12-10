/*
 * CloudNote v1.0 -- a tiny note keeper used for the heap exploitation lab.
 *
 * The program is intentionally small: a fixed table of notes, a line based
 * menu, and four basic operations (create / edit / show / delete).
 *
 * Build: see Makefile (gcc -no-pie -fno-stack-protector -z noexecstack).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define MAX_NOTES       16
#define MIN_NOTE_SIZE   0x10
#define MAX_NOTE_SIZE   0x4f0

typedef struct {
    long  size;
    char *data;
} Note;

static Note notes[MAX_NOTES];

/* ---------------------------------------------------------------- input -- */

static int read_byte(void)
{
    unsigned char c;

    if (read(0, &c, 1) != 1)
        exit(0);
    return (int)c;
}

static void readn(void *dst, long n)
{
    char *p = (char *)dst;
    long got = 0;

    while (got < n) {
        ssize_t r = read(0, p + got, (size_t)(n - got));
        if (r <= 0)
            exit(0);
        got += r;
    }
}

/* read one line and convert it to a number; the trailing newline is eaten */
static long read_num(void)
{
    char buf[0x20];
    int  len = 0;
    int  c;

    do {
        c = read_byte();
    } while (c == ' ' || c == '\t' || c == '\n' || c == '\r');

    while (c != '\n' && c != '\r' && len < (int)sizeof(buf) - 1) {
        buf[len++] = (char)c;
        c = read_byte();
    }
    buf[len] = '\0';
    return atol(buf);
}

/* --------------------------------------------------------------- notes -- */

static int valid_slot(long idx)
{
    return idx >= 0 && idx < MAX_NOTES;
}

static void create_note(void)
{
    long idx, size;

    printf("slot> ");
    idx = read_num();
    if (!valid_slot(idx)) {
        puts("invalid slot");
        return;
    }
    if (notes[idx].data != NULL) {
        puts("slot is occupied");
        return;
    }
    printf("size> ");
    size = read_num();
    if (size < MIN_NOTE_SIZE || size > MAX_NOTE_SIZE) {
        puts("unsupported size");
        return;
    }
    printf("data> ");
    notes[idx].data = malloc((size_t)size);
    if (notes[idx].data == NULL) {
        puts("out of memory");
        exit(1);
    }
    notes[idx].size = size;
    readn(notes[idx].data, size);

    puts("note created");
}

static void edit_note(void)
{
    long idx;

    printf("slot> ");
    idx = read_num();
    if (!valid_slot(idx) || notes[idx].data == NULL) {
        puts("invalid slot");
        return;
    }
    printf("data> ");
    readn(notes[idx].data, notes[idx].size);

    puts("note saved");
}

static void show_note(void)
{
    long idx;

    printf("slot> ");
    idx = read_num();
    if (!valid_slot(idx) || notes[idx].data == NULL) {
        puts("invalid slot");
        return;
    }
    printf("content: ");
    write(1, notes[idx].data, (size_t)notes[idx].size);
    putchar('\n');
}

static void delete_note(void)
{
    long idx;

    printf("slot> ");
    idx = read_num();
    if (!valid_slot(idx) || notes[idx].data == NULL) {
        puts("invalid slot");
        return;
    }
    free(notes[idx].data);

    puts("note removed");
}

/* ----------------------------------------------------------------- ui --- */

static void banner(void)
{
    puts("=========================================");
    puts("            CloudNote  v1.0              ");
    puts("    keep your inspiration in (heap) mem  ");
    puts("=========================================");
}

static void menu(void)
{
    puts("");
    puts("  1. New note");
    puts("  2. Edit note");
    puts("  3. Show note");
    puts("  4. Delete note");
    puts("  5. About");
    puts("  0. Exit");
    printf("> ");
}

int main(void)
{
    long choice;

    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);

    banner();
    for (;;) {
        menu();
        choice = read_num();
        switch (choice) {
        case 1:
            create_note();
            break;
        case 2:
            edit_note();
            break;
        case 3:
            show_note();
            break;
        case 4:
            delete_note();
            break;
        case 5:
            puts("CloudNote v1.0, a heap lab target. Notes live in malloc() memory.");
            break;
        case 0:
            puts("bye");
            return 0;
        default:
            puts("unknown option");
            break;
        }
    }
}
