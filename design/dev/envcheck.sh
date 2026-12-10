#!/bin/bash
cd "/mnt/f/软件系统与安全/_exp2_work/2b_design/src/challenge"
echo "===== libc version / build ====="
dpkg -l libc6 2>/dev/null | tail -2
md5sum /lib/x86_64-linux-gnu/libc.so.6
echo
echo "===== .got.plt section ====="
readelf -S cloudnote | grep -A1 -E "got|data|bss"
echo
echo "===== libc tcache related strings ====="
strings -tx /lib/x86_64-linux-gnu/libc.so.6 | grep -iE "tcache|unaligned" | head -20
echo
echo "===== quick glibc tcache behaviour test ====="
cat > /tmp/tc.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>
int main(void) {
    void *a = malloc(0x18);
    void *b = malloc(0x18);
    printf("a=%p b=%p\n", a, b);
    free(a);
    printf("after free a: %016lx %016lx\n", *(unsigned long*)a, *(unsigned long*)((char*)a+8));
    free(a);   /* double free of the same chunk */
    printf("double free did not abort\n");
    return 0;
}
EOF
cc -o /tmp/tc /tmp/tc.c
/tmp/tc; echo "exit=$?"
