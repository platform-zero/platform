"""Opaque byte pipes. No HTTP termination or client-supplied destination."""
import contextlib
import select
import socket
import threading


def stream(a,b):
    with a,b:
        ends={a:b,b:a}
        while ends:
            ready,_,_=select.select(list(ends),[],[],120)
            if not ready: return
            for s in ready:
                data=s.recv(65536)
                if data: ends[s].sendall(data)
                else: ends.pop(s).shutdown(socket.SHUT_WR)


def serve(server,connect,check):
    def worker(client):
        try:
            with client: stream(client,connect())
        except OSError: pass  # the browser may cancel speculative connections
    def listen():
        while True:
            try: client,addr=server.accept()
            except OSError: return
            if check(addr): threading.Thread(target=worker,args=(client,),daemon=True).start()
            else: client.close()
    server.listen(32)
    threading.Thread(target=listen,daemon=True).start()


def guest(port, address):
    server=socket.socket(socket.AF_VSOCK,socket.SOCK_STREAM);server.bind((socket.VMADDR_CID_ANY,port))
    serve(server,lambda:socket.create_connection(address,10),lambda addr:addr[0]==socket.VMADDR_CID_HOST)
    return server


@contextlib.contextmanager
def host(cid,port):
    def connect():
        sock=socket.socket(socket.AF_VSOCK,socket.SOCK_STREAM);sock.settimeout(10)
        try: sock.connect((cid,port));sock.settimeout(None);return sock
        except BaseException: sock.close();raise
    with socket.socket() as server:
        server.bind(('127.0.0.1',0));serve(server,connect,lambda addr:addr[0]=='127.0.0.1')
        yield server.getsockname()[1]
