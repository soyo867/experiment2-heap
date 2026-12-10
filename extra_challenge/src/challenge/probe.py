from pwn import *
context.log_level = 'error'
e = ELF('./fastpad', checksec=False)
print(e.checksec())
print('notes      =', hex(e.sym['notes']))
print('sizes      =', hex(e.sym['sizes']))
print('got printf =', hex(e.got['printf']))
print('got free   =', hex(e.got['free']))
print('plt free   =', hex(e.plt['free']))
print('main       =', hex(e.sym['main']))
libc = ELF('./libc.so.6', checksec=False)
print('libc printf=', hex(libc.sym['printf']), ' system=', hex(libc.sym['system']))
