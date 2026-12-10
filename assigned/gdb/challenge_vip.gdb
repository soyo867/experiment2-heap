set pagination off
set confirm off
set height 0
set width 0

# 复现 B：在 win 判定函数 check_vip() 上断点，观察全局变量 vip_score 在
# large bin attack 前后从 0 变成 p2 的 chunk 地址（一个很大的堆地址）。
# 输入文件由 exp.py --record-input 生成，是把 exp 实际发送的字节原样重放。
file ./challenge
break check_vip
commands
silent
printf "[gdb] check_vip: vip_score = %lu (0x%lx)    notes[0].ptr = %p    notes[2].ptr = %p\n", vip_score, vip_score, notes[0].ptr, notes[2].ptr
continue
end
run < ../../assets/challenge_exp_input.bin
