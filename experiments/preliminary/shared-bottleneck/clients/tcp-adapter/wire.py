"""One nonblocking TCP/TLS socket. No resolver, pool, reconnect, or drain."""
import errno
import os
import select
import socket
import ssl


class Outcome(Exception):
    def __init__(self, at, status, reason=None, code=None):
        super().__init__(reason)
        self.at = at
        self.status = status
        self.reason = reason
        self.code = int(status in ('error', 'timeout')) if code is None else code


def tls_context(ca):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # Trust only the supplied CA, with verification and DNS name checking on.
    context.load_verify_locations(cafile=ca)
    context.set_alpn_protocols(['h2'])
    context.options |= ssl.OP_NO_TICKET
    return context


def socket_addr(addr):
    ip, port = addr[:2]
    return '[{}]:{}'.format(ip, port) if ':' in ip else '{}:{}'.format(ip, port)


class Wire:
    def __init__(self, tick, wakeup):
        self.tick = tick
        self.wakeup = wakeup
        self.sock = None
        self.attempted = False

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def wait(self, read=False, write=False, until=None):
        while True:
            now = self.tick()
            if until is not None and now >= until:
                return False
            wake = self.wakeup()
            if until is not None:
                wake = min(wake, until)
            readable, writable, _ = select.select([self.sock] if read else [], [self.sock] if write else [],
                                                  [], max(0, wake - now) / 1_000_000_000)
            self.tick()
            if readable or writable:
                return True

    def connect(self, args, context):
        if self.attempted:
            raise Outcome(self.tick(), 'error', 'forbidden_reconnect', code=2)
        self.attempted = True
        self.sock = socket.socket(args.family, socket.SOCK_STREAM)
        self.sock.setblocking(False)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            if args.bind_address is not None:
                self.sock.bind(args.bind_address)
            self.tick()
            error = self.sock.connect_ex(args.peer)
            if error in (errno.EINPROGRESS, errno.EALREADY, errno.EINTR, errno.EWOULDBLOCK):
                self.wait(write=True)
                error = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if error:
                raise OSError(error, os.strerror(error))
            self.sock = context.wrap_socket(self.sock, server_hostname=args.server_name,
                                            do_handshake_on_connect=False, suppress_ragged_eofs=False)
            # Setup has no active request/progress, so tick cannot write logs here.
            while True:
                self.tick()
                try:
                    self.sock.do_handshake()
                    break
                except ssl.SSLWantReadError:
                    self.wait(read=True)
                except ssl.SSLWantWriteError:
                    self.wait(write=True)
        except ssl.SSLCertVerificationError as err:
            raise Outcome(self.tick(), 'error', 'tls_verification: ' + str(err)) from err
        except OSError as err:
            raise Outcome(self.tick(), 'error', 'tcp_tls_setup: ' + str(err)) from err
        at = self.tick()
        if self.sock.session_reused:
            raise Outcome(at, 'error', 'forbidden_tls_resumption', code=2)
        alpn = self.sock.selected_alpn_protocol()
        if alpn != 'h2':
            raise Outcome(at, 'error', 'tls_alpn_mismatch')
        fields = dict(alpn=alpn, local_addr=socket_addr(self.sock.getsockname()),
                      peer_addr=socket_addr(self.sock.getpeername()), tls_version=self.sock.version())
        if hasattr(socket, 'TCP_CONGESTION'):
            value = self.sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16)
            fields['client_tcp_cc'] = value.split(b'\0', 1)[0].decode('ascii')
        return fields

    def recv(self, until):
        while True:
            self.tick()
            try:
                # Try first so OpenSSL-buffered plaintext is visible without select().
                return self.sock.recv(64 * 1024)
            except ssl.SSLWantReadError:
                if not self.wait(read=True, until=until):
                    return None
            except ssl.SSLWantWriteError:
                # Finish pending TLS control output before taking another action.
                self.wait(write=True)
            except OSError as err:
                raise Outcome(self.tick(), 'error', 'tcp_tls_read: ' + str(err)) from err

    def send(self, data):
        pending = memoryview(data)
        while pending:
            self.tick()
            try:
                sent = self.sock.send(pending)
            except ssl.SSLWantReadError:
                self.wait(read=True)
            except ssl.SSLWantWriteError:
                self.wait(write=True)
            except OSError as err:
                raise Outcome(self.tick(), 'error', 'tcp_tls_write: ' + str(err)) from err
            else:
                if not sent:
                    raise Outcome(self.tick(), 'error', 'tcp_tls_write_closed')
                pending = pending[sent:]
