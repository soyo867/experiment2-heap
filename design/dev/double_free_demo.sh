#!/bin/bash
# Evidence: a plain double free of the same tcache chunk is detected by
# glibc 2.35's random tcache key, so the intended route has to use the UAF.
cat > /tmp/double_free_demo.c <<'EOF'
#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    void *a = malloc(0x18);
    printf("chunk at %p\n", a);
    free(a);
    printf("after first free : fd = %p , key = %p\n",
           *(void **)a, *(void **)((char *)a + 8));
    free(a);   /* second free of the same pointer */
    printf("unreachable: double free was not detected\n");
    return 0;
}
EOF
cc -O0 -o /tmp/double_free_demo /tmp/double_free_demo.c
echo '$ /tmp/double_free_demo; echo exit=$?'
/tmp/double_free_demo
echo "exit=$?"
