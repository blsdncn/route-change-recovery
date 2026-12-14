"""One nonblocking TCP/TLS socket. No resolver, pool, reconnect, or drain."""
import errno
import os
import re
import select
import socket
import ssl

_ETAG_RE = re.compile(rb'"[\x21\x23-\x7e]*"')
_CONTENT_RANGE_RE = re.compile(rb'bytes ([0-9]+)-([0-9]+)/([0-9]+)')
_STATUS_RE = re.compile(rb'[2-5][0-9]{2}')
_UINT_RE = re.compile(rb'[0-9]+')
_RETRYABLE_ERRNOS = frozenset(filter(None, (
    getattr(errno, name, None)
    for name in ('ECONNRESET', 'EPIPE', 'ECONNABORTED', 'ETIMEDOUT', 'ENOTCONN', 'EHOSTUNREACH', 'ENETUNREACH')
)))
_NON_RETRYABLE_SSL_REASONS = frozenset((
    'BAD_RECORD_MAC', 'DECRYPTION_FAILED_OR_BAD_RECORD_MAC', 'DECRYPTION_FAILED',
    'RECORD_LENGTH_MISMATCH', 'WRONG_VERSION_NUMBER', 'TLSV1_ALERT_DECRYPT_ERROR',
    'SSLV3_ALERT_BAD_RECORD_MAC', 'TLSV1_ALERT_BAD_RECORD_MAC', 'TLSV1_ALERT_RECORD_OVERFLOW',
    'CERTIFICATE_VERIFY_FAILED', 'UNKNOWN_PROTOCOL',
))


class Outcome(Exception):
    def __init__(self, at, status, reason=None, code=None, retryable=False, cause=None):
        super().__init__(reason)
        self.at = at
        self.status = status
        self.reason = reason
        self.code = int(status in ('error', 'timeout')) if code is None else code
        self.retryable = retryable
        self.cause = cause


def classify_io_error(err):
    """Return (retryable, cause) for an OSError/SSLError on an established socket."""
    if isinstance(err, ssl.SSLCertVerificationError):
        return False, 'tls_verification'
    if isinstance(err, (ssl.SSLEOFError, ssl.SSLZeroReturnError)):
        return True, 'tls_eof'
    if isinstance(err, ConnectionResetError) or err.errno == errno.ECONNRESET:
        return True, 'tcp_reset'
    if isinstance(err, BrokenPipeError) or err.errno == errno.EPIPE:
        return True, 'tcp_broken_pipe'
    if isinstance(err, ConnectionAbortedError) or err.errno == errno.ECONNABORTED:
        return True, 'tcp_aborted'
    if isinstance(err, ssl.SSLError):
        reason = getattr(err, 'reason', None)
        if reason in _NON_RETRYABLE_SSL_REASONS:
            return False, 'tls_error'
        if err.errno in _RETRYABLE_ERRNOS or err.errno == ssl.SSL_ERROR_SYSCALL or reason == 'UNEXPECTED_EOF_WHILE_READING':
            return True, 'tls_socket_error'
        if err.errno in (None, 0):
            return True, 'tls_socket_error'
        return False, 'tls_error'
    if err.errno in _RETRYABLE_ERRNOS:
        return True, 'socket_error'
    return False, 'socket_error'


def parse_strong_etag(headers):
    """Return an ASCII strong ETag quoted-string if exactly one valid strong ETag is present."""
    values = [value.strip(b' \t') for name, value in headers if name == b'etag']
    if len(values) != 1:
        return None
    raw = values[0]
    if _ETAG_RE.fullmatch(raw) is None:
        return None
    return raw.decode('ascii')


def parse_content_range(value):
    """Parse a strict single-range Content-Range header: 'bytes start-end/total'."""
    match = _CONTENT_RANGE_RE.fullmatch(value.strip(b' \t'))
    if match is None:
        return None
    start, end, total = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if start > end or end >= total:
        return None
    return start, end, total


def validate_range_response(headers, expected_start, expected_total):
    """Validate HTTP/2 response headers for a Range resume request.

    Returns (http_status, error_reason_or_None). Rejects 200, 416, non-identity
    encoding, and any Content-Range or Content-Length mismatch.
    """
    statuses = [value for name, value in headers if name == b':status']
    if len(statuses) != 1 or _STATUS_RE.fullmatch(statuses[0]) is None:
        return None, 'invalid_http_status'
    status = int(statuses[0])
    if status == 200:
        return status, 'range_resume_unexpected_200'
    if status == 416:
        return status, 'range_resume_416'
    if status != 206:
        return status, 'range_resume_http_status'
    identity = all(value.strip(b' \t').lower() == b'identity'
                   for name, value in headers if name == b'content-encoding')
    if not identity:
        return status, 'response_content_encoding'
    ranges = [value for name, value in headers if name == b'content-range']
    if len(ranges) != 1:
        return status, 'range_resume_content_range'
    parsed = parse_content_range(ranges[0])
    if parsed != (expected_start, expected_total - 1, expected_total):
        return status, 'range_resume_content_range'
    lengths = [value.strip(b' \t') for name, value in headers if name == b'content-length']
    if len(lengths) > 1:
        return status, 'range_resume_content_length'
    if len(lengths) == 1:
        if _UINT_RE.fullmatch(lengths[0]) is None or int(lengths[0]) != expected_total - expected_start:
            return status, 'range_resume_content_length'
    return status, None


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
        self.tcp_connected_at = None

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
            self.tcp_connected_at = self.tick()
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
                retryable, cause = classify_io_error(err)
                raise Outcome(self.tick(), 'error', 'tcp_tls_read: ' + str(err),
                              retryable=retryable, cause=cause) from err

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
                retryable, cause = classify_io_error(err)
                raise Outcome(self.tick(), 'error', 'tcp_tls_write: ' + str(err),
                              retryable=retryable, cause=cause) from err
            else:
                if not sent:
                    raise Outcome(self.tick(), 'error', 'tcp_tls_write_closed',
                                  retryable=True, cause='premature_eof')
                pending = pending[sent:]
