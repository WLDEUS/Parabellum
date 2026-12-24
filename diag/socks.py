import socket,threading,sys
def rd(c,n):
    b=b""
    while len(b)<n:
        x=c.recv(n-len(b))
        if not x: raise EOFError
        b+=x
    return b
def pump(a,b):
    try:
        while True:
            x=a.recv(65536)
            if not x: break
            b.sendall(x)
    except OSError: pass
    for s in (a,b):
        try: s.shutdown(2)
        except OSError: pass
def h(c):
    try:
        v,n=rd(c,2); m=rd(c,n); u="-"
        if 2 in m:
            c.sendall(b"\5\2"); rd(c,1); u=rd(c,rd(c,1)[0]).decode(); rd(c,rd(c,1)[0]); c.sendall(b"\1\0")
        else: c.sendall(b"\5\0")
        _,cmd,_,t=rd(c,4)
        if t==1: d=socket.inet_ntoa(rd(c,4))
        elif t==3: d=rd(c,rd(c,1)[0]).decode()
        else: d=socket.inet_ntop(socket.AF_INET6,rd(c,16))
        p=int.from_bytes(rd(c,2),"big")
        print("SOCKS",u,cmd,d,p,flush=True)
        # Fake exit: always a fixed address of the same site, never a system lookup.
        r=socket.create_connection((sys.argv[2] if t==3 else d,p),10)
        c.sendall(b"\5\0\0\1"+b"\0"*6)
        threading.Thread(target=pump,args=(c,r),daemon=True).start(); pump(r,c)
    except Exception as e: print("ERR",repr(e),flush=True); c.close()
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",int(sys.argv[1]))); s.listen(64)
while True: threading.Thread(target=h,args=(s.accept()[0],),daemon=True).start()
