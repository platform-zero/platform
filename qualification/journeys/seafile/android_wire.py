"""Byte-transparent forwarding between the private emulator namespace and the VM edge. No TLS termination."""
import asyncio
import sys


async def relay(reader, writer, connect):
    async def copy(r,w):
        while chunk := await r.read(65536):
            w.write(chunk); await w.drain()
        if w.can_write_eof():
            w.write_eof()
    remote = None
    try:
        other, remote = await connect()
        await asyncio.gather(copy(reader,remote), copy(other,writer))
    except (ConnectionError,OSError):
        pass
    finally:
        writer.close()
        if remote: remote.close()


async def serve(mode, path, port):
    if mode == 'host':
        server = await asyncio.start_unix_server(lambda r,w: relay(r,w,lambda: asyncio.open_connection('127.0.0.1',port)),path=path)
    elif mode == 'device':
        server = await asyncio.start_server(lambda r,w: relay(r,w,lambda: asyncio.open_unix_connection(path)),host='127.0.0.1',port=443)
    else: raise ValueError('unknown relay')
    async with server: await server.serve_forever()


if __name__ == '__main__': asyncio.run(serve(sys.argv[1],sys.argv[2],int(sys.argv[3])))
