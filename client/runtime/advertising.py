"""One bounded, silent, account-scoped media slot; never a browser/webview.

Only administrator metadata from the authenticated service chooses a resource.
All external sockets use PhysicalTransport. Authenticated server metadata
supplies only public CDN addresses, avoiding the user's proxy/fake-IP DNS. Media is
hash-pinned, cached privately, and decoded in a resource-limited child from an
in-memory byte stream, not a URL. No remote HTML, scripts, audio or redirects.
"""
import hashlib
import http.client
import io
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

from wire import Denied

MAX_DOWNLOAD = 8 * 1024 * 1024
MAX_DECODED = 8 * 1024 * 1024
MAX_OUTPUT = 2 * MAX_DECODED + 65536
MAX_FRAMES = 150
MAX_SECONDS = 30
WIDTH, HEIGHT = 256, 48
REFRESH_SECONDS = 60
PLACEHOLDER = {'enabled': False, 'title': '广告位，招租', 'target_url': '', 'kind': 'placeholder',
               'media_url': '', 'media_sha256': '', 'media_addresses': [], 'updated_at': 0}
UI_FIELDS = ('enabled', 'title', 'kind', 'media_url', 'media_sha256', 'target_url', 'updated_at')


def public_address(value):
    address = ipaddress.IPv4Address(value)
    if not address.is_global:
        raise ValueError('广告素材不能访问本机、私网或特殊地址')
    return str(address)


def media_url(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 2048 or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError('广告地址无效')
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None or \
            parsed.password is not None or parsed.port not in (None, 443) or parsed.fragment:
        raise ValueError('广告地址必须是无凭据的 HTTPS 地址')
    host = parsed.hostname.encode('idna').decode('ascii').lower()
    if len(host) > 253 or not re.fullmatch(r'[a-z0-9.-]+', host) or host.endswith('.'):
        raise ValueError('广告域名无效')
    try:
        public_address(host)
    except ipaddress.AddressValueError:
        if '.' not in host or any(not label or len(label) > 63 or label.startswith('-') or label.endswith('-')
                                   for label in host.split('.')):
            raise ValueError('广告域名无效') from None
    path = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
    if any(ord(c) < 32 or ord(c) == 127 for c in urllib.parse.unquote(path)):
        raise ValueError('广告路径无效')
    return host, urllib.parse.quote(path, safe="/%?=&:;+,$@!~*'()-._")


def descriptor(value):
    if not isinstance(value, dict) or type(value.get('enabled')) is not bool:
        raise ValueError('广告配置无效')
    title = value.get('title')
    if not isinstance(title, str) or not 1 <= len(title) <= 100 or any(ord(c) < 32 for c in title):
        raise ValueError('广告标题无效')
    target = value.get('target_url', '')
    if target:
        media_url(target)
    kind = value.get('kind')
    if kind not in ('placeholder', 'image', 'animation', 'video'):
        raise ValueError('广告类型无效')
    updated_at = value.get('updated_at', 0)
    if type(updated_at) is not int or not 0 <= updated_at < 2**63:
        raise ValueError('广告更新时间无效')
    result = {'enabled': value['enabled'], 'title': title, 'target_url': target, 'kind': kind,
              'media_url': '', 'media_sha256': '', 'media_addresses': [], 'updated_at': updated_at}
    if value['enabled'] and kind != 'placeholder':
        media_url(value.get('media_url'))
        digest = value.get('media_sha256')
        if not isinstance(digest, str) or not re.fullmatch(r'[a-fA-F0-9]{64}', digest):
            raise ValueError('广告素材缺少有效摘要')
        addresses = value.get('media_addresses', [])
        if not isinstance(addresses, list) or len(addresses) > 2 or any(not isinstance(item, str) for item in addresses):
            raise ValueError('广告素材地址无效')
        addresses = [public_address(item) for item in addresses]
        if len(set(addresses)) != len(addresses):
            raise ValueError('广告素材地址重复')
        result.update(media_url=value['media_url'], media_sha256=digest.lower(), media_addresses=addresses)
    return result


def ui_descriptor(value):
    # The native account schema deliberately rejects unknown fields. CDN
    # addresses belong only to the downloader, not to that public UI schema.
    # Keep strict validation on both sides rather than relaxing serde parsing.
    validated = descriptor(value)
    return {key: validated[key] for key in UI_FIELDS}


def public_tls():
    import certifi
    # Bundle Mozilla roots. Do not inherit SSL_CERT_FILE or VPN-installed roots.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=certifi.where())
    return context


class Downloader:
    def __init__(self, transport, context=None):
        self.transport = transport
        self.context = context or public_tls()

    def get(self, host, address, path, accept, limit, deadline):
        public_address(address)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('广告下载已超时')
        raw = self.transport.socket('tcp', (address, 443))
        try:
            raw.settimeout(min(5, remaining))
            with self.context.wrap_socket(raw, server_hostname=host) as stream:
                request = (f'GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n'
                           f'Accept: {accept}\r\nAccept-Encoding: identity\r\nUser-Agent: Remote-Link-Media/1\r\n\r\n')
                stream.sendall(request.encode('ascii'))
                response = http.client.HTTPResponse(stream)
                try:
                    response.begin()
                    lengths = response.headers.get_all('Content-Length', [])
                    if response.status != 200 or len(lengths) > 1 or response.headers.get('Content-Encoding', 'identity') != 'identity' or \
                            response.headers.get('Transfer-Encoding') not in (None, 'chunked') or \
                            lengths and (not lengths[0].isdigit() or int(lengths[0]) > limit):
                        raise ValueError('广告素材响应不受支持')
                    chunks, size = [], 0
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise TimeoutError('广告下载已超时')
                        stream.settimeout(min(5, remaining))
                        chunk = response.read1(min(65536, limit + 1 - size))
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > limit:
                            raise ValueError('广告素材过大')
                        chunks.append(chunk)
                    if lengths and int(lengths[0]) != size:
                        raise ValueError('广告素材长度不匹配')
                    return b''.join(chunks), response.headers.get('Content-Type', '').split(';')[0].lower()
                finally:
                    response.close()
        finally:
            raw.close()

    def addresses(self, host, value):
        try:
            return [public_address(host)]
        except ipaddress.AddressValueError:
            pass
        # Only the current TLS/device/account-authenticated descriptor can
        # select addresses. No arbitrary DNS API, system DNS or VPN fallback.
        if media_url(value['media_url'])[0] != host:
            raise ValueError('广告素材域名不匹配')
        addresses = descriptor(value)['media_addresses']
        if not addresses:
            raise ValueError('广告素材地址暂不可用')
        return addresses

    def download(self, value):
        host, path = media_url(value['media_url'])
        deadline = time.monotonic() + 12
        addresses = self.addresses(host, value)
        error = None
        for address in addresses:
            try:
                body, mime = self.get(host, address, path, 'image/png,image/jpeg,image/gif,video/mp4', MAX_DOWNLOAD, deadline)
                if not body or hashlib.sha256(body).hexdigest() != value['media_sha256']:
                    raise ValueError('广告素材摘要不匹配')
                allowed = {'image': ('image/png', 'image/jpeg'), 'animation': ('image/gif',), 'video': ('video/mp4',)}
                if mime not in allowed[value['kind']]:
                    raise ValueError('广告素材类型不匹配')
                return body
            except OSError as failure:
                error = failure
        raise OSError('广告素材下载失败') from error


def private_directory(path):
    path = Path(path)
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('广告缓存目录权限无效')
    return path


def private_bytes(path, limit):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(descriptor, 'rb') as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077 or info.st_size > limit:
            raise ValueError('广告缓存文件权限或大小无效')
        value = source.read(limit + 1)
        if len(value) > limit:
            raise ValueError('广告缓存过大')
        return value


def cached(cache, value, downloader):
    cache = private_directory(cache)
    path = cache / 'media.bin'
    if path.exists() or path.is_symlink():
        previous = private_bytes(path, MAX_DOWNLOAD)
        if hashlib.sha256(previous).hexdigest() == value['media_sha256']:
            return path
    body = downloader.download(value)
    if not body or len(body) > MAX_DOWNLOAD or hashlib.sha256(body).hexdigest() != value['media_sha256']:
        raise ValueError('广告缓存内容校验失败')
    descriptor, temp = tempfile.mkstemp(prefix='download-', dir=cache)
    try:
        with os.fdopen(descriptor, 'wb') as output:
            output.write(body)
        os.replace(temp, path)  # Only this slot's one hash-checked asset.
    finally:
        Path(temp).unlink(missing_ok=True)
    return path


def decode_bytes(body, kind):
    import av
    # Force a small set of inert formats, never an ffmpeg URL/playlist/dref.
    if kind == 'image' and body.startswith(b'\x89PNG\r\n\x1a\n'):
        fmt = 'png_pipe'
    elif kind == 'image' and body.startswith(b'\xff\xd8\xff'):
        fmt = 'jpeg_pipe'
    elif kind == 'animation' and body[:6] in (b'GIF87a', b'GIF89a'):
        fmt = 'gif'
    elif kind == 'video' and len(body) >= 12 and body[4:8] == b'ftyp':
        fmt = 'mov'
    else:
        raise ValueError('广告素材格式不受支持')
    frames, used, last, last_input = [], 0, -1., -1.
    with av.open(io.BytesIO(body), mode='r', format=fmt,
                 options={'protocol_whitelist': '', 'enable_drefs': '0', 'use_absolute_path': '0'}) as source:
        if len(source.streams.video) != 1:
            raise ValueError('广告只能包含一个视频流')
        stream = source.streams.video[0]
        stream.codec_context.thread_count = 1
        if not 1 <= stream.width <= 2048 or not 1 <= stream.height <= 2048:
            raise ValueError('广告分辨率超出限制')
        if source.duration is not None and source.duration / av.time_base > MAX_SECONDS + .01:
            raise ValueError('广告时长超出限制')
        for index, frame in enumerate(source.decode(stream)):
            if index > 1200 or not 1 <= frame.width <= 2048 or not 1 <= frame.height <= 2048:
                raise ValueError('广告帧数或分辨率超出限制')
            second = float(frame.time or 0)
            if not math.isfinite(second) or second < last_input or second > MAX_SECONDS:
                raise ValueError('广告时间戳无效')
            last_input = second
            if kind != 'image' and frames and second - last < .19:
                continue  # At most five displayed frames per second.
            factor = min(WIDTH / frame.width, HEIGHT / frame.height, 1.)
            width, height = max(1, int(frame.width * factor)), max(1, int(frame.height * factor))
            rgba = frame.reformat(width=width, height=height, format='rgba', threads=1).to_ndarray().tobytes()
            used += len(rgba)
            if used > MAX_DECODED or len(frames) >= MAX_FRAMES:
                raise ValueError('广告解码内存超出限制')
            frames.append({'at': second, 'width': width, 'height': height, 'rgba': rgba.hex()})
            last = second
            if kind == 'image':
                break
    if not frames:
        raise ValueError('广告素材没有有效画面')
    # Short/static animations still have a positive, bounded loop duration.
    duration = max(.2, min(MAX_SECONDS, last_input + .2))
    return {'duration': duration, 'frames': frames}


def validate_movie(value):
    if not isinstance(value, dict) or type(value.get('duration')) not in (float, int) or \
            not math.isfinite(value['duration']) or not 0 < value['duration'] <= MAX_SECONDS:
        raise ValueError('广告解码结果无效')
    frames, size, last = value.get('frames'), 0, -1.
    if not isinstance(frames, list) or not 1 <= len(frames) <= MAX_FRAMES:
        raise ValueError('广告解码帧数无效')
    for frame in frames:
        if not isinstance(frame, dict) or type(frame.get('width')) is not int or type(frame.get('height')) is not int or \
                not 1 <= frame['width'] <= WIDTH or not 1 <= frame['height'] <= HEIGHT or \
                type(frame.get('at')) not in (float, int) or not math.isfinite(frame['at']) or \
                not max(0, last) <= frame['at'] <= value['duration'] or not isinstance(frame.get('rgba'), str) or \
                len(frame['rgba']) != frame['width'] * frame['height'] * 8:
            raise ValueError('广告解码画面无效')
        pixels = bytes.fromhex(frame['rgba'])
        frame['rgba'] = pixels  # Store bytes once; IPC encodes only the current frame.
        size += len(pixels)
        if size > MAX_DECODED:
            raise ValueError('广告解码结果过大')
        last = frame['at']
    return value


def decode_file(path, kind):
    cache = private_directory(Path(path).parent)
    output_fd, output_path = tempfile.mkstemp(prefix='decoded-', dir=cache)
    command = [sys.executable, '--advertisement-decode', str(path), kind] if getattr(sys, 'frozen', False) else \
        [sys.executable, str(Path(__file__).resolve()), '--decode', str(path), kind]
    child = None
    try:
        with os.fdopen(output_fd, 'wb') as output:
            environment = dict(os.environ, OPENBLAS_NUM_THREADS='1', OMP_NUM_THREADS='1')
            child = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                                     close_fds=True, env=environment)
            try:
                child.wait(timeout=12)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=3)
                raise ValueError('广告解码已超时') from None
        if child.returncode != 0:
            raise ValueError('广告素材无法安全解码')
        return validate_movie(json.loads(private_bytes(output_path, MAX_OUTPUT)))
    finally:
        if child is not None and child.poll() is None:
            child.kill()
            child.wait(timeout=3)
        Path(output_path).unlink(missing_ok=True)


def confine_decoder():
    """Fail closed on Linux without Landlock/seccomp; applies to this child only.

    Libraries/input are preloaded by decoder_main. No new filesystem reads or
    writes, sockets, exec, tracing or signalling other processes are allowed.
    Existing stdin/stdout/stderr FDs and anonymous memory remain usable.
    """
    import ctypes
    machine = os.uname().machine
    numbers = {
        'x86_64': (0xc000003e, [41, 42, 43, 44, 45, 46, 47, 49, 50, 53, 56, 57, 58, 59, 62, 101,
                              200, 234, 288, 304, 310, 311, 322, 424, 425, 426, 427, 435]),
        'aarch64': (0xc00000b7, [117, 129, 130, 131, 198, 199, 200, 201, 202, 203, 206, 207, 211,
                              212, 220, 221, 242, 265, 270, 271, 281, 424, 425, 426, 427, 435]),
    }
    if machine not in numbers:
        raise ValueError('此平台尚未支持安全广告解码')
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    abi = libc.syscall(444, 0, 0, 1)  # LANDLOCK_CREATE_RULESET_VERSION
    if abi < 1 or libc.prctl(38, 1, 0, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise ValueError('系统不支持安全广告隔离')
    class Ruleset(ctypes.Structure):
        _fields_ = [('handled_access_fs', ctypes.c_uint64)]
    access = (1 << 13) - 1
    if abi >= 2:
        access |= 1 << 13  # REFER
    if abi >= 3:
        access |= 1 << 14  # TRUNCATE
    if abi >= 5:
        access |= 1 << 15  # IOCTL_DEV
    ruleset = Ruleset(access)
    fd = libc.syscall(444, ctypes.byref(ruleset), ctypes.sizeof(ruleset), 0)
    if fd < 0:
        raise ValueError('无法限制广告解码文件访问')
    try:
        if libc.syscall(446, fd, 0) != 0:  # No allowed-path rules: deny all new file access.
            raise ValueError('无法限制广告解码文件访问')
    finally:
        os.close(fd)
    class Filter(ctypes.Structure):
        _fields_ = [('code', ctypes.c_ushort), ('jt', ctypes.c_ubyte), ('jf', ctypes.c_ubyte), ('k', ctypes.c_uint32)]
    class Program(ctypes.Structure):
        _fields_ = [('length', ctypes.c_ushort), ('filter', ctypes.POINTER(Filter))]
    arch, denied = numbers[machine]
    # Verify the native syscall ABI; disallow x32/alternate syscall dispatch.
    instructions = [(0x20, 0, 0, 4), (0x15, 1, 0, arch), (0x06, 0, 0, 0x80000000),
                    (0x20, 0, 0, 0), (0x35, 0, 1, 0x40000000), (0x06, 0, 0, 0x80000000)]
    for number in denied:
        instructions.extend([(0x15, 0, 1, number), (0x06, 0, 0, 0x00050001)])  # EPERM
    instructions.append((0x06, 0, 0, 0x7fff0000))
    filters = (Filter * len(instructions))(*(Filter(*item) for item in instructions))
    program = Program(len(filters), filters)
    if libc.prctl(22, 2, ctypes.byref(program), 0, 0) != 0:  # PR_SET_SECCOMP / FILTER
        raise ValueError('无法限制广告解码网络访问')


def decoder_main(path, kind):
    import resource
    # Limits are applied INSIDE the child, not an unsafe preexec_fn on the
    # multi-threaded agent. Decode failures cannot terminate the device service.
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (8, 8))
    resource.setrlimit(resource.RLIMIT_AS, (1024 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT, MAX_OUTPUT))
    body = private_bytes(path, MAX_DOWNLOAD)
    import av  # Preload packaged libraries before denying new file access.
    import av.subtitles.stream  # noqa: F401; container stream wrappers import this lazily.
    import av.video.stream  # noqa: F401
    import av.audio.stream  # noqa: F401
    import av.video.reformatter  # noqa: F401
    import numpy  # noqa: F401; VideoFrame.to_ndarray imports it on first use.
    # Prewarm the exact pixel conversion used below before enabling Landlock.
    av.VideoFrame(1, 1, 'rgba').to_ndarray()
    confine_decoder()
    value = decode_bytes(body, kind)
    sys.stdout.write(json.dumps(value, separators=(',', ':')))


class MediaSlot:
    def __init__(self, agent, downloader=None, decoder=decode_file):
        self.agent = agent
        self.downloader = downloader
        self.decoder = decoder
        self.lock = threading.RLock()
        self.generation = 0
        self.busy = False
        self.next_refresh = 0.
        self.current = dict(PLACEHOLDER)
        self.movie = None
        self.started = 0.
        self.version = ''
        self.phase = 'idle'
        self.error_type = None

    def clear(self):
        with self.lock:
            self.generation += 1
            self.movie = None
            self.current = dict(PLACEHOLDER)
            self.version = ''
            self.next_refresh = 0.
            self.phase, self.error_type = 'idle', None

    def snapshot(self):
        # Support diagnostics, never a URL, media bytes, exception message,
        # account token or browser details. No additional public endpoint.
        with self.lock:
            return {'busy': self.busy, 'phase': self.phase, 'error_type': self.error_type,
                    'enabled': self.current['enabled'], 'kind': self.current['kind'],
                    'frames': len(self.movie['frames']) if self.movie else 0}

    def mark(self, generation, phase):
        with self.lock:
            if generation == self.generation:
                self.phase, self.error_type = phase, None

    def frame(self, token):
        self.agent.local_account(token)
        if self.agent.is_guest(token):
            return {'advertisement': ui_descriptor(PLACEHOLDER)}
        with self.lock:
            if not self.busy and time.monotonic() >= self.next_refresh:
                self.busy = True
                self.next_refresh = time.monotonic() + REFRESH_SECONDS
                generation = self.generation
                threading.Thread(target=self.refresh, args=(token, generation), daemon=True,
                                 name='remote-link-media').start()
            result = {'advertisement': ui_descriptor(self.current)}
            if self.movie:
                at = (time.monotonic() - self.started) % self.movie['duration']
                frames = self.movie['frames']
                index = max((i for i, item in enumerate(frames) if item['at'] <= at), default=0)
                frame = frames[index]
                result['frame'] = {key: frame[key] for key in ('width', 'height')}
                result['frame'].update(rgba=frame['rgba'].hex(), id=f'{self.version}:{index}')
            return result

    def refresh(self, token, generation):
        try:
            self.mark(generation, 'metadata')
            status, value, _tls = self.agent.transport.request('GET', '/v1/advertisement', token=token)
            if status != 200:
                raise ValueError('广告配置暂不可用')
            value = descriptor(value)
            version = value.get('media_sha256', '') + ':' + value['kind']
            movie = None
            if value['enabled'] and value['kind'] != 'placeholder':
                with self.lock:
                    movie = self.movie if self.version == version else None
                if movie is None:
                    if self.downloader is None:
                        self.downloader = Downloader(self.agent.transport)
                    downloader = self.downloader
                    self.mark(generation, 'download')
                    path = cached(self.agent.state / 'advertisement-cache', value, downloader)
                    self.mark(generation, 'decode')
                    movie = self.decoder(path, value['kind'])
            with self.lock:
                if generation != self.generation:
                    return  # A late result cannot revive a signed-out account.
                if version != self.version:
                    self.started = time.monotonic()
                self.current, self.movie, self.version = value, movie, version
                self.phase, self.error_type = 'ready', None
        except (Denied, OSError, ValueError, TypeError, KeyError, http.client.HTTPException, subprocess.SubprocessError) as error:
            with self.lock:
                if generation == self.generation:
                    self.current, self.movie, self.version = dict(PLACEHOLDER), None, ''
                    self.error_type = type(error).__name__
        finally:
            with self.lock:
                self.busy = False


if __name__ == '__main__':
    if len(sys.argv) != 4 or sys.argv[1] != '--decode':
        raise SystemExit(2)
    try:
        decoder_main(sys.argv[2], sys.argv[3])
    except Exception:
        # Child input paths/codec errors are intentionally not printed.
        raise SystemExit(1) from None
