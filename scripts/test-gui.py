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

        def call(op, expected=200, source=origin, key=token, **fields):
            request = Request(origin + '/api', data=json.dumps(dict(op=op, **fields)).encode(),
                              headers={'Origin': source, 'x-horon-session': key,
                                       'Content-Type': 'application/json'})
            try:
                with urlopen(request, timeout=10) as reply:
                    assert reply.status == expected, (op, reply.status)
                    return json.load(reply)
            except HTTPError as exc:
                assert exc.code == expected, (op, exc.code)

        call('rooms', 403, source='https://example.org')
        call('rooms', 403, key='')
        call('shutdown', 422)
        call('create', room='hello')
        call('create', 409, room='hello')
        assert call('rooms')[0]['room'] == 'hello'
        message = dict(room='hello', text='안녕하세요', id='first')
        call('send', **message)
        call('send', **message)
        page = call('history', room='hello', after=0)
        assert len(page) == 1 and page[0]['untrusted']['text'] == '안녕하세요'
        call('invite', room='hello', peer='horon')
        rooms = subprocess.check_output(command + ['--as', 'horon', 'rooms'], timeout=10)
        assert json.loads(rooms)[0]['role'] == 'invited'
    finally:
        gui.terminate()
        gui.wait(timeout=10)
        subprocess.run(command + ['shutdown'], check=True, timeout=15)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        test_gui(sys.argv[1], Path(tmp) / 'node')
