/*
 * large_bin_attack_mitigation.c —— 演示 glibc >= 2.30 新增的两条 large bin 检查
 *
 * 用法：
 *   ./large_bin_attack_mitigation 1   # 篡改 bk_nextsize，触发 "corrupted (nextsize)"
 *   ./large_bin_attack_mitigation 2   # 篡改 bk，          触发 "corrupted (bk)"
 *
 * 说明：
 *   2.30+ 在 large bin 插入的“常规分支”（待插入 chunk 不小于该 bin 中最小的 chunk）
 *   中增加了两条检查：
 *     if (fwd->bk_nextsize->fd_nextsize != fwd)  malloc_printerr("...(nextsize)");
 *     if (bck->fd != fwd)                        malloc_printerr("...(bk)");
 *   因此旧版“让 unsorted chunk 大于链表中最小 chunk”的 large bin attack 被拦下。
 *   只有最小的那个分支（< chunksize_nomask(bck->bk)）没有检查，
 *   这也是 glibc 2.35 仍能完成 large bin attack 的原因。
 *
 * 本程序故意触发这两条检查，进程会以 SIGABRT 结束（这是预期行为，用于证明检查生效）。
 *
 * 编译：gcc -g -O0 -o large_bin_attack_mitigation large_bin_attack_mitigation.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

static size_t  target = 0;
static size_t *p1 = NULL;
static size_t *p2 = NULL;

static void print_chunk(const char *name, size_t *p)
{
    printf("    %-4s chunk=%p size=0x%lx fd=%p bk=%p fd_nextsize=%p bk_nextsize=%p\n",
           name, (void *)(p - 2), (unsigned long)p[-1],
           (void *)p[0], (void *)p[1], (void *)p[2], (void *)p[3]);
}

int main(int argc, char **argv)
{
    setvbuf(stdin, NULL, _IONBF, 0);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);

    int mode = (argc > 1) ? atoi(argv[1]) : 0;
    if (mode != 1 && mode != 2) {
        printf("usage: %s <1|2>\n", argv[0]);
        printf("  1: 篡改 bk_nextsize 触发 largebin double linked list corrupted (nextsize)\n");
        printf("  2: 篡改 bk          触发 largebin double linked list corrupted (bk)\n");
        return 0;
    }

    printf("=====================================================================\n");
    printf(" glibc 2.35 中 large bin 插入的两条完整性检查（mode %d）\n", mode);
    printf("=====================================================================\n");
    printf("[*] 本程序故意让待插入的 chunk 比 bin 中最小 chunk 更大，\n");
    printf("    从而进入带检查的“常规分支”，进程将因 malloc_printerr 而 abort。\n\n");

    /* p1 较小(0x420)，p2 较大(0x430)，二者仍属于同一个 large bin(64) */
    printf("[1] p1 = malloc(0x418)  -> chunk 0x420\n");
    p1 = malloc(0x418);
    printf("[1] guard1 = malloc(0x18)\n");
    malloc(0x18);
    printf("[2] p2 = malloc(0x428)  -> chunk 0x430（比 p1 大）\n");
    p2 = malloc(0x428);
    printf("[2] guard2 = malloc(0x18)\n");
    malloc(0x18);

    printf("\n[3] free(p1)\n");
    free(p1);
    printf("[4] g3 = malloc(0x438)   /* 把 p1 整理进 large bin(64) */\n");
    size_t *g3 = malloc(0x438);
    printf("    g3 = %p\n", (void *)g3);
    print_chunk("p1", p1);

    printf("\n[5] free(p2)             /* p2 进入 unsorted bin */\n");
    free(p2);

    if (mode == 1) {
        printf("\n[6] 篡改 p1->bk_nextsize = &target - 0x20 = %p\n",
               (void *)(&target - 4));
        p1[3] = (size_t)(&target - 4);
        printf("    （此时 target = %lu，所以检查读到 fwd->bk_nextsize->fd_nextsize = 0 != fwd）\n",
               (unsigned long)target);
    } else {
        printf("\n[6] 篡改 p1->bk = &target - 0x10 = %p\n", (void *)(&target - 2));
        p1[1] = (size_t)(&target - 2);
        printf("    （bk_nextsize 保持合法，先通过 nextsize 检查；随后 bck->fd 读到 target = 0 != fwd）\n");
    }
    print_chunk("p1", p1);

    printf("\n[7] g4 = malloc(0x438)：这一次 p2(0x430) 比 bin 中的 p1(0x420) 大，\n");
    printf("    进入“常规分支”，触发 2.30+ 新增的检查，预期进程 abort：\n\n");
    fflush(stdout);
    size_t *g4 = malloc(0x438);
    (void)g4;

    /* 正常情况下不会执行到这里 */
    printf("[-] 未触发检查？target = 0x%lx\n", (unsigned long)target);
    return 0;
}
