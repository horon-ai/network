"""Drive the installed screen's HTTP contract against a fresh local relay."""
import json
import re
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def test_gui(binary, home):
    command = [binary, '--home', home]
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        address = '127.0.0.1:' + str(sock.getsockname()[1])
    subprocess.run(command + ['setup', '--bind', address, '--no-start'],
                   stdout=subprocess.DEVNULL, check=True, timeout=30)
    gui = subprocess.Popen(command + ['gui', '--no-open'], stderr=subprocess.PIPE, text=True)
    try:
        gui.stderr.readline()
        link = re.fullmatch(r'(http://127\.0\.0\.1:\d+)/#([0-9a-f]{64})', gui.stderr.readline().strip())
        if link is None:
            raise RuntimeError('GUI did not start on a private loopback port')
        origin, token = link.groups()

        def call(op, expected=200, source=origin, key=token, extra_headers=None, **fields):
            headers = {'Origin': source, 'x-horon-session': key, 'Content-Type': 'application/json'}
            if extra_headers:
                headers.update(extra_headers)
            request = Request(origin + '/api', data=json.dumps(dict(op=op, **fields)).encode(),
                              headers=headers)
            try:
                with urlopen(request, timeout=10) as reply:
                    assert reply.status == expected, (op, reply.status)
                    return json.load(reply)
            except HTTPError as exc:
                assert exc.code == expected, (op, exc.code)

        with urlopen(origin + '/', timeout=10) as index:
            assert index.headers.get('X-Frame-Options') == 'DENY'
            assert index.headers.get('Cross-Origin-Resource-Policy') == 'same-origin'
            assert index.headers.get('X-Content-Type-Options') == 'nosniff'
            assert index.headers.get('Cache-Control') == 'no-store'
            assert index.headers.get('Referrer-Policy') == 'no-referrer'
            assert 'camera=()' in (index.headers.get('Permissions-Policy') or '')
        with urlopen(origin + '/app.js', timeout=10) as script:
            assert 'charset=utf-8' in (script.headers.get('Content-Type') or '').lower()

        call('rooms', 403, source='https://example.org')
        call('rooms', 403, key='')
        call('rooms', 403, extra_headers={'Sec-Fetch-Site': 'cross-site'})
        call('rooms', 403, extra_headers={'Host': 'evil.example'})
        call('rooms', 200, extra_headers={'Sec-Fetch-Site': 'same-origin'})
        call('shutdown', 422)
        call('create', room='hello')
        call('create', 409, room='hello')
        call('history', 400, room='hello', after=-1)
        call('invite', 400, room='hello', peer='unknown')
        assert call('rooms')[0]['room'] == 'hello'
        message = dict(room='hello', text='안녕하세요', id='first')
        call('send', **message)
        call('send', **message)
        page = call('history', room='hello', after=0)
        assert len(page) == 1 and page[0]['untrusted']['text'] == '안녕하세요'
        call('invite', room='hello', peer='horon')
        rooms = subprocess.check_output(command + ['--as', 'horon', 'rooms'], timeout=10)
        assert json.loads(rooms)[0]['role'] == 'invited'

        # End-to-end encrypted room via GUI API: plaintext stays off network.db.
        call('create', room='vault', e2ee=True)
        listed = {r['room']: r for r in call('rooms')}
        assert listed['vault']['e2ee'] is True
        assert listed['hello']['e2ee'] is False
        secret_note = 'GUI-E2EE-비밀-메모-9401'
        call('send', room='vault', text=secret_note, id='e2ee-first')
        e2ee_page = call('history', room='vault', after=0)
        assert len(e2ee_page) == 1
        assert e2ee_page[0]['e2ee'] is True
        assert e2ee_page[0]['decrypted'] is True
        assert e2ee_page[0]['untrusted']['text'] == secret_note
        synced = call('sync_keys', room='vault')
        assert synced['e2ee'] is True
        raw_db = (Path(home) / 'network.db').read_bytes()
        assert secret_note.encode('utf-8') not in raw_db
    finally:
        gui.terminate()
        gui.wait(timeout=10)
        subprocess.run(command + ['shutdown'], check=True, timeout=15)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        test_gui(sys.argv[1], Path(tmp) / 'node')
