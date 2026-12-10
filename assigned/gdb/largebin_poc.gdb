set pagination off
set confirm off
set height 0
set width 0

# 复现 A：在 large bin 插入路径的关键阶段观察 chunk / bin 链表
file ./large_bin_attack
break checkpoint
commands
silent
printf "\n===== [gdb] 到达 checkpoint(%d) =====\n", n
if n == 1
  printf "[gdb] 初始布局：p1(chunk 0x430)、p2(chunk 0x420)，各自后面有 0x20 的 guard\n"
  printf "[gdb] p1 的 chunk 头（prev_size | size | fd | bk | fd_nextsize | bk_nextsize）：\n"
  x/6gx p1-2
  printf "[gdb] p2 的 chunk 头：\n"
  x/6gx p2-2
end
if n == 2
  printf "[gdb] free(p1) 之后：p1 在 unsorted bin 中，fd/bk 都指向 unsorted bin 头部（libc 地址）\n"
  x/6gx p1-2
  printf "[gdb] unsorted bin 的 fd 指向（即 bin head 的 fd，应等于 p1 chunk）：\n"
  x/2gx *(void **)(p1+0)
end
if n == 3
  printf "[gdb] malloc(0x438) 之后：p1 被整理进 large bin(64)\n"
  printf "[gdb]   fd/bk 指向 large bin head（libc）；只有一个 chunk 时 fd_nextsize/bk_nextsize 指向自己\n"
  x/6gx p1-2
  printf "[gdb] 通过 p1->fd 找到 large bin head，并看 head 的 fd/bk（都应为 p1 chunk）：\n"
  x/4gx *(void **)(p1+0)
end
if n == 4
  printf "[gdb] free(p2) 之后：p2 在 unsorted bin 中\n"
  x/6gx p2-2
end
if n == 5
  printf "[gdb] 漏洞利用：p1 已被 free，但 UAF 把 p1->bk_nextsize 改成 &target-0x20\n"
  printf "[gdb]   target 地址 = %p，期望 p1->bk_nextsize = %p\n", &target, (void *)(&target - 4)
  x/6gx p1-2
end
if n == 6
  printf "[gdb] 插入完成后：target 应被写成 p2 的 chunk 地址\n"
  printf "[gdb] p2 chunk = %p, &target = %p\n", (void *)(p2-2), &target
  printf "[gdb] target 内容：\n"
  x/1gx &target
  printf "[gdb] 此时 large bin(64) 的链表：head -> fd -> ...（head 从 p1->fd 得到）\n"
  printf "[gdb] p1 chunk：\n"
  x/6gx p1-2
  printf "[gdb] p2 chunk：\n"
  x/6gx p2-2
end
continue
end
run
