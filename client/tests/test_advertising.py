"""Offline ad safety, cache, playback and logout races. No external requests."""
import copy
from email.message import Message
import hashlib
import http.client
import http.server
import io
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

import advertising as ads


def metadata(body=b'test', kind='image'):
    return {'enabled': True, 'title': 'test advertisement', 'kind': kind,
            'media_url': 'https://cdn.example.com/media', 'media_sha256': hashlib.sha256(body).hexdigest(),
            'target_url': 'https://example.com/advertising', 'media_addresses': ['9.9.9.9'], 'updated_at': 1}


class Response:
    def __init__(self, body, mime, status=200, length=None):
        self.body = io.BytesIO(body)
        self.status = status
        self.headers = Message()
        self.headers['Content-Type'] = mime
        if length is not False:
            self.headers['Content-Length'] = str(len(body) if length is None else length)
    def begin(self):
        pass
    def read1(self, amount):
        return self.body.read(amount)
    def close(self):
        pass


class AdvertisingSafety(unittest.TestCase):
    def test_urls_reject_local_credentials_redirect_parameters_and_protocols(self):
        self.assertEqual(ads.media_url('https://cdn.example.com/a.png?q=1'), ('cdn.example.com', '/a.png?q=1'))
        for value in ('http://example.com/a', 'https://u:p@example.com', 'https://example.com:8443',
                      'https://127.0.0.1', 'https://10.0.0.1', 'https://169.254.169.254',
                      'https://2130706433', 'https://localhost', 'https://example.com/#fragment',
                      'https://example.com/%0d%0aHeader:value', 'file:///tmp/secret', None):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ads.media_url(value)

    def test_descriptors_never_accept_missing_hash_or_unknown_media(self):
        value = ads.descriptor(metadata())
        self.assertEqual(value['media_sha256'], hashlib.sha256(b'test').hexdigest())
        for key, invalid in [('media_sha256', 'not-a-digest'), ('kind', 'html'), ('enabled', 1),
                             ('updated_at', True), ('target_url', 'javascript:alert(1)'), ('title', '\nunsafe')]:
            value = metadata()
            value[key] = invalid
            with self.subTest(key=key), self.assertRaises(ValueError):
                ads.descriptor(value)
        self.assertEqual(ads.descriptor(dict(metadata(), enabled=False))['media_url'], '')

    def test_only_authenticated_metadata_addresses_are_used_without_system_or_proxy_dns(self):
        transport = Mock()
        downloader = ads.Downloader(transport, Mock())
        with patch('socket.getaddrinfo', side_effect=AssertionError('no system DNS')):
            self.assertEqual(downloader.addresses('cdn.example.com', metadata()), ['9.9.9.9'])
            for addresses in ([], ['9.9.9.9', '192.168.10.55'], ['9.9.9.9'] * 3, ['9.9.9.9'] * 2, [True]):
                with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                    downloader.addresses('cdn.example.com', dict(metadata(), media_addresses=addresses))
            with self.assertRaises(ValueError):
                downloader.addresses('other.example.com', metadata())
        transport.socket.assert_not_called()

    def test_native_ui_schema_never_receives_internal_download_fields(self):
        value = metadata()
        value['untrusted_extra'] = 'not UI data'
        public = ads.ui_descriptor(value)
        self.assertEqual(set(public), set(ads.UI_FIELDS))
        self.assertNotIn('media_addresses', public)
        self.assertNotIn('untrusted_extra', public)
        self.assertEqual(ads.descriptor(value)['media_addresses'], ['9.9.9.9'])
        with self.assertRaises(ValueError):
            ads.ui_descriptor(dict(value, media_sha256='invalid'))

    def test_real_account_http_bridge_preserves_the_strict_native_advertisement_schema(self):
        from agent import account_handler
        agent = Mock()
        agent.transport.request.return_value = (200, metadata(), 'TLSv1.3')
        with http.server.ThreadingHTTPServer(('127.0.0.1', 0), account_handler(agent)) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={'poll_interval': .01}, daemon=True)
            thread.start()
            connection = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=2)
            try:
                connection.request('GET', '/v1/advertisement', headers={'Host': '127.0.0.1:32116',
                                                                         'Authorization': 'Bearer unit-only'})
                response = connection.getresponse()
                self.assertEqual(response.status, 200)
                self.assertEqual(set(json.loads(response.read())), set(ads.UI_FIELDS))
                agent.transport.request.assert_called_once_with('GET', '/v1/advertisement', None, 'unit-only')
            finally:
                connection.close()
                server.shutdown()
                thread.join(2)

    def test_download_hash_type_and_resource_caps_cannot_be_bypassed(self):
        downloader = ads.Downloader(Mock(), Mock())
        downloader.addresses = Mock(return_value=['9.9.9.9'])
        downloader.get = Mock(return_value=(b'test', 'image/png'))
        self.assertEqual(downloader.download(metadata()), b'test')
        for body, mime in [(b'wrong', 'image/png'), (b'test', 'text/html'), (b'', 'image/png')]:
            downloader.get.return_value = (body, mime)
            with self.assertRaises(ValueError):
                downloader.download(metadata())

    def test_https_uses_bound_socket_correct_sni_and_no_account_or_browser_credentials(self):
        transport, context, raw, stream = Mock(), Mock(), Mock(), Mock()
        transport.socket.return_value = raw
        context.wrap_socket.return_value.__enter__ = Mock(return_value=stream)
        context.wrap_socket.return_value.__exit__ = Mock(return_value=False)
        with patch('advertising.http.client.HTTPResponse', return_value=Response(b'test', 'image/png')):
            value = ads.Downloader(transport, context).get('cdn.example.com', '9.9.9.9', '/media', 'image/png', 4,
                                                         time.monotonic() + 10)
        self.assertEqual(value, (b'test', 'image/png'))
        transport.socket.assert_called_once_with('tcp', ('9.9.9.9', 443))
        context.wrap_socket.assert_called_once_with(raw, server_hostname='cdn.example.com')
        request = stream.sendall.call_args.args[0]
        self.assertNotIn(b'Authorization', request)
        self.assertNotIn(b'Cookie', request)
        self.assertIn(b'Host: cdn.example.com', request)
        raw.close.assert_called()

    def test_http_redirect_gzip_duplicate_lengths_oversize_and_truncation_fail_closed(self):
        context = Mock()
        context.wrap_socket.return_value.__enter__ = Mock(return_value=Mock())
        context.wrap_socket.return_value.__exit__ = Mock(return_value=False)
        values = [Response(b'test', 'image/png', status=302), Response(b'test', 'image/png', length=100),
                  Response(b'test!', 'image/png', length=False), Response(b'test', 'image/png', length=2)]
        compressed = Response(b'test', 'image/png')
        compressed.headers['Content-Encoding'] = 'gzip'
        values.append(compressed)
        duplicated = Response(b'test', 'image/png')
        duplicated.headers['Content-Length'] = '4'
        values.append(duplicated)
        for response in values:
            with self.subTest(headers=str(response.headers)), patch('advertising.http.client.HTTPResponse', return_value=response), \
                    self.assertRaises(ValueError):
                ads.Downloader(Mock(), context).get('cdn.example.com', '9.9.9.9', '/media', 'image/png', 4,
                                                   time.monotonic() + 10)

    def test_public_tls_has_hostname_checks_and_bundled_roots_not_environment(self):
        with patch.dict(os.environ, {'SSL_CERT_FILE': '/does/not/exist', 'HTTPS_PROXY': 'http://127.0.0.1:1'}):
            context = ads.public_tls()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertGreater(len(context.get_ca_certs()), 50)

    def test_single_private_cache_is_hash_checked_and_never_follows_symlinks(self):
        with tempfile.TemporaryDirectory() as root:
            cache = Path(root) / 'cache'
            downloader = Mock()
            downloader.download.return_value = b'test'
            path = ads.cached(cache, metadata(), downloader)
            self.assertEqual(path.read_bytes(), b'test')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            ads.cached(cache, metadata(), downloader)
            downloader.download.assert_called_once()
            path.write_bytes(b'corrupted')
            ads.cached(cache, metadata(), downloader)
            self.assertEqual(downloader.download.call_count, 2)
            path.unlink()
            outside = Path(root) / 'outside'
            outside.write_bytes(b'test')
            path.symlink_to(outside)
            with self.assertRaises(OSError):
                ads.cached(cache, metadata(), downloader)
            self.assertEqual(outside.read_bytes(), b'test')

    def test_cache_rejects_world_readable_and_hash_substitution(self):
        with tempfile.TemporaryDirectory() as root:
            cache = Path(root) / 'cache'
            downloader = Mock()
            downloader.download.return_value = b'wrong'
            with self.assertRaises(ValueError):
                ads.cached(cache, metadata(), downloader)
            cache.chmod(0o755)
            with self.assertRaises(ValueError):
                ads.cached(cache, metadata(), downloader)

    def test_decoder_results_are_bounded_before_gui_conversion(self):
        good = {'duration': .2, 'frames': [{'at': 0., 'width': 1, 'height': 1, 'rgba': 'ff0000ff'}]}
        self.assertEqual(ads.validate_movie(copy.deepcopy(good))['frames'][0]['rgba'], b'\xff\0\0\xff')
        for key, value in [('width', 257), ('height', 49), ('rgba', 'bad'), ('at', -1), ('at', float('nan'))]:
            changed = copy.deepcopy(good)
            changed['frames'][0][key] = value
            with self.assertRaises(ValueError):
                ads.validate_movie(changed)
        with self.assertRaises(ValueError):
            ads.validate_movie({'duration': 31, 'frames': []})


class DecoderPlayback(unittest.TestCase):
    def png(self):
        import av
        output = io.BytesIO()
        with av.open(output, 'w', format='image2pipe') as movie:
            stream = movie.add_stream('png', rate=1)
            stream.width, stream.height, stream.pix_fmt = 16, 16, 'rgb24'
            frame = av.VideoFrame(16, 16, 'rgb24')
            frame.planes[0].update(b'\xff\0\0' * (frame.planes[0].buffer_size // 3))
            for packet in stream.encode(frame):
                movie.mux(packet)
            for packet in stream.encode():
                movie.mux(packet)
        return output.getvalue()

    def test_png_decoder_and_resource_limited_child_render_real_pixels(self):
        data = self.png()
        direct = ads.validate_movie(ads.decode_bytes(data, 'image'))
        self.assertEqual(direct['frames'][0]['rgba'][:4], b'\xff\0\0\xff')
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'media.bin'
            path.write_bytes(data)
            path.chmod(0o600)
            child = ads.decode_file(path, 'image')
            self.assertEqual(child['frames'][0]['rgba'], direct['frames'][0]['rgba'])
            self.assertEqual(sorted(p.name for p in Path(root).iterdir()), ['media.bin'])

    def test_two_frame_gif_changes_real_pixels_with_a_bounded_timeline(self):
        # Hand-authored 1x1 black/red GIF89a fixture, 20cs per frame.
        data = b'GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\0\0' + \
            b'!\xf9\x04\x08\x14\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0' + \
            b'!\xf9\x04\x08\x14\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\x02\x4c\x01\0;'
        movie = ads.validate_movie(ads.decode_bytes(data, 'animation'))
        self.assertEqual(len(movie['frames']), 2)
        self.assertNotEqual(movie['frames'][0]['rgba'], movie['frames'][1]['rgba'])
        self.assertAlmostEqual(movie['frames'][1]['at'], .2)
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'media.bin'
            path.write_bytes(data)
            path.chmod(0o600)
            confined = ads.decode_file(path, 'animation')
            self.assertEqual([f['rgba'] for f in movie['frames']], [f['rgba'] for f in confined['frames']])

    def test_silent_mp4_decodes_frames_without_reading_audio_or_network(self):
        import av
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / 'test.mp4'
            with av.open(str(path), 'w', format='mp4') as container:
                stream = container.add_stream('libx264', rate=5)
                stream.width, stream.height, stream.pix_fmt = 16, 16, 'yuv420p'
                for index in range(5):
                    frame = av.VideoFrame(16, 16, 'yuv420p')
                    for plane in frame.planes:
                        plane.update(bytes([40 + index * 20]) * plane.buffer_size)
                    for packet in stream.encode(frame):
                        container.mux(packet)
                for packet in stream.encode():
                    container.mux(packet)
            movie = ads.validate_movie(ads.decode_bytes(path.read_bytes(), 'video'))
            self.assertEqual(len(movie['frames']), 5)
            self.assertNotEqual(movie['frames'][0]['rgba'], movie['frames'][-1]['rgba'])
            self.assertLessEqual(movie['duration'], 2)
            path.chmod(0o600)
            confined = ads.decode_file(path, 'video')
            self.assertEqual([f['rgba'] for f in movie['frames']], [f['rgba'] for f in confined['frames']])

    def test_html_svg_playlist_and_wrong_format_are_not_decoded(self):
        for kind, body in [('image', b'<svg/onload=alert(1)>'), ('video', b'#EXTM3U\nhttps://evil.invalid'),
                           ('animation', self.png()), ('image', b'<html>')]:
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                ads.decode_bytes(body, kind)

    def test_decoder_child_cannot_open_files_or_network_sockets(self):
        # The irreversible policies are applied only inside our own child.
        program = '''import advertising, socket
advertising.confine_decoder()
for action in (lambda: open('/etc/hostname', 'rb'), lambda: socket.socket()):
 try:
  action()
  raise SystemExit(1)
 except PermissionError:
  pass
print('confined')
'''
        result = subprocess.run([sys.executable, '-c', program], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'confined')


class SlotLifecycle(unittest.TestCase):
    def agent(self, root):
        agent = Mock()
        agent.state = Path(root)
        agent.is_guest.return_value = False
        agent.transport.request.return_value = (200, metadata(), 'TLSv1.3')
        return agent

    def movie(self):
        return {'duration': .4, 'frames': [{'at': 0., 'width': 1, 'height': 1, 'rgba': b'\xff\0\0\xff'},
                                         {'at': .2, 'width': 1, 'height': 1, 'rgba': b'\0\xff\0\xff'}]}

    def test_frame_is_immediate_bounded_and_login_scoped_without_global_busy(self):
        with tempfile.TemporaryDirectory() as root:
            agent = self.agent(root)
            downloader = Mock()
            downloader.download.return_value = b'test'
            decoder = Mock(return_value=self.movie())
            slot = ads.MediaSlot(agent, downloader, decoder)
            slot.refresh('test-token', slot.generation)
            slot.next_refresh = time.monotonic() + 60
            first = slot.frame('test-token')
            self.assertEqual(first['frame']['rgba'], 'ff0000ff')
            self.assertEqual(set(first['advertisement']), set(ads.UI_FIELDS))
            self.assertNotIn('media_addresses', first['advertisement'])
            self.assertEqual(slot.current['media_addresses'], ['9.9.9.9'])
            slot.started -= .22
            self.assertEqual(slot.frame('test-token')['frame']['rgba'], '00ff00ff')
            self.assertEqual(agent.transport.request.call_count, 1)
            slot.refresh('test-token', slot.generation)
            downloader.download.assert_called_once()
            decoder.assert_called_once()
            agent.local_account.assert_called_with('test-token')

    def test_late_decoder_result_cannot_revive_signed_out_media(self):
        with tempfile.TemporaryDirectory() as root:
            agent = self.agent(root)
            decoder_entered, release = threading.Event(), threading.Event()
            downloader = Mock()
            downloader.download.return_value = b'test'
            def decoder(*_args):
                decoder_entered.set()
                if not release.wait(2):
                    raise TimeoutError('test timeout')
                return self.movie()
            slot = ads.MediaSlot(agent, downloader, decoder)
            slot.frame('test-token')
            self.assertTrue(decoder_entered.wait(2))
            slot.clear()
            release.set()
            deadline = time.monotonic() + 2
            while slot.busy and time.monotonic() < deadline:
                time.sleep(.01)
            self.assertFalse(slot.busy)
            self.assertIsNone(slot.movie)
            self.assertFalse(slot.current['enabled'])
            self.assertIsNone(slot.snapshot()['error_type'])
            self.assertEqual(slot.snapshot()['phase'], 'idle')
            self.assertNotIn('token', json.dumps(slot.snapshot()))

    def test_guest_and_failed_media_never_publish_old_frame_or_trigger_remote_actions(self):
        with tempfile.TemporaryDirectory() as root:
            agent = self.agent(root)
            slot = ads.MediaSlot(agent, Mock(), Mock())
            agent.is_guest.return_value = True
            self.assertFalse(slot.frame('guest-token')['advertisement']['enabled'])
            self.assertEqual(set(slot.frame('guest-token')['advertisement']), set(ads.UI_FIELDS))
            agent.transport.request.assert_not_called()
            agent.is_guest.return_value = False
            slot.movie = self.movie()
            agent.transport.request.side_effect = OSError('test unavailable')
            slot.refresh('test-token', slot.generation)
            self.assertIsNone(slot.movie)
            self.assertFalse(slot.current['enabled'])
            self.assertEqual(slot.snapshot()['error_type'], 'OSError')
            self.assertEqual(slot.snapshot()['phase'], 'metadata')
            agent.unbind.assert_not_called()
            agent.rpc.assert_not_called()

    def test_device_reenrollment_denial_is_contained_without_thread_traceback_or_account_mutation(self):
        from wire import Denied
        with tempfile.TemporaryDirectory() as root:
            agent = self.agent(root)
            slot = ads.MediaSlot(agent, Mock(), Mock())
            slot.busy = True
            slot.movie = self.movie()
            agent.transport.request.side_effect = Denied(503, 'private diagnostic must not escape',
                                                         registration_required=True)
            slot.refresh('test-token', slot.generation)
            self.assertFalse(slot.busy)
            self.assertIsNone(slot.movie)
            self.assertFalse(slot.current['enabled'])
            self.assertEqual(slot.snapshot()['error_type'], 'Denied')
            self.assertNotIn('private diagnostic', json.dumps(slot.snapshot()))
            agent.unbind.assert_not_called()
            agent.rpc.assert_not_called()


if __name__ == '__main__':
    unittest.main()
