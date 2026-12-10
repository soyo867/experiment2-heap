set pagination off
set confirm off
set print pretty off
break show_note
run < /tmp/cloudnote_gdb_input.bin
printf "\n===== notes[] table (freed chunks keep their pointer) =====\n"
print notes[0]
print notes[1]
print notes[2]
print notes[3]
printf "\n===== chunk A data - 0x10 (freed into unsorted bin) =====\n"
x/4gx notes[0].data-0x10
printf "\n===== chunk C data - 0x10 (tail of tcache[0x20]) =====\n"
x/4gx notes[2].data-0x10
printf "\n===== chunk D data - 0x10 (head of tcache[0x20]) =====\n"
x/4gx notes[3].data-0x10
printf "\n===== tcache_perthread_struct: counts[0] (0x20 bin) at heap+0x10, entries[0] at heap+0x90 =====\n"
set $heap = (char *)notes[2].data - 0x7c0
printf "heap base = %p\n", $heap
x/2uh $heap + 0x10
x/2gx $heap + 0x90
printf "\n===== safe-linking decode of C->fd: (C->fd ^ (C>>12)) should be NULL =====\n"
p/x *(unsigned long *)notes[2].data ^ ((unsigned long)notes[2].data >> 12)
printf "\n===== safe-linking decode of D->fd: (D->fd ^ (D>>12)) should be C = %p =====\n", notes[2].data
p/x *(unsigned long *)notes[3].data ^ ((unsigned long)notes[3].data >> 12)
printf "\n===== unsorted bin fd (main_arena + 0x60) =====\n"
p/x *(unsigned long *)notes[0].data
info proc mappings
quit
