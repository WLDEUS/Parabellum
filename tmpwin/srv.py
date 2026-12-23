import asyncio, asyncssh, sys
class S(asyncssh.SSHServer):
    def connection_made(self, c): self.c = c
    def begin_auth(self, u): self.c.set_authorized_keys(r"C:\pbt\k.pub"); return True
    def public_key_auth_supported(self): return True
    def connection_requested(self, h, p, oh, op): print("open", h, p, flush=True); return p == 17090
    def server_requested(self, h, p): print("listen", h, p, flush=True); return True
async def main():
    await asyncssh.create_server(S, "127.0.0.1", 18822, server_host_keys=[r"C:\pbt\hk"]); print("up", flush=True); await asyncio.Event().wait()
asyncio.run(main())
