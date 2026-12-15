"""What the review of December 2026 found in the recorder and its proxy. Each test failed before its fix."""

import contextlib
import http.client
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
from proxy_fake import FakeProvider, Reply

import mnestiq.signer_service
from mnestiq import FileSink, Recorder
from mnestiq.cli import main
from mnestiq.proxy import ModelProxy
from mnestiq.verify import verify_file

KEY = "sk-made-up-0123456789abcdefghijklmnopqrstuvwxyz"
CHAT = "/openai/v1/chat/completions"
BODY = json.dumps({"model": "m", "messages": [{"role": "user", "content": "from a page"}]}).encode()


@pytest.fixture
def fake():
    provider = FakeProvider()
    yield provider
    provider.close()


@pytest.fixture
def start(tmp_path, fake, key):
    made = []

    def make(**kw):
        path = tmp_path / f"evidence{len(made)}.jsonl"
        rec = Recorder(FileSink(path), agent_id="support-bot", signing_key=key)
        proxy = ModelProxy(rec, upstreams=[f"openai={fake.url}"], **{"listen": "127.0.0.1:0", **kw})
        made.append((proxy, rec))
        proxy.start()
        return proxy, rec, path

    yield make
    for proxy, rec in made:
        proxy.close()
        rec.close()


def _records(path, event_type=None):
    records = [json.loads(line) for line in path.read_bytes().splitlines()]
    return [r for r in records if event_type is None or r.get("event_type") == event_type]


def _post(proxy, headers=None, path=CHAT, body=BODY):
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
    conn.request("POST", path, body=body, headers=headers or {})
    response = conn.getresponse()
    answer = response.status, response.read()
    conn.close()
    return answer


# A web page must not write evidence

@pytest.mark.parametrize("headers", [
    {"Origin": "https://page.example", "Content-Type": "text/plain"},
    {"Origin": "null"},
    {"Origin": "http://127.0.0.1:3000"},
    {"Sec-Fetch-Site": "cross-site"},
    {"Sec-Fetch-Site": "same-site"},
    {"Sec-Fetch-Site": "same-origin"},
])
def test_a_call_from_a_web_page_is_refused_and_leaves_no_record(start, fake, headers):
    proxy, _, path = start()
    status, answer = _post(proxy, headers)
    assert status == 403 and b"--allow-origin" in answer
    assert fake.seen == [] and _records(path, "llm_call") == []


def test_agents_outside_a_browser_and_an_allowed_window_still_work(start, fake):
    proxy, _, _ = start(allow_origins=["http://localhost:3000/"])
    assert _post(proxy)[0] == 200
    assert _post(proxy, {"Sec-Fetch-Site": "none"})[0] == 200
    assert _post(proxy, {"Origin": "http://localhost:3000", "Sec-Fetch-Site": "cross-site"})[0] == 200
    assert _post(proxy, {"Origin": "http://localhost:3001"})[0] == 403
    assert len(fake.seen) == 3


@pytest.mark.parametrize("head", [
    "POST /nowhere HTTP/1.1\r\nHost: 127.0.0.1\r\n",
    "POST /openai/v1/chat/completions HTTP/1.1\r\nHost: page.example\r\n",
    "POST /openai/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://page.example\r\n",
])
@pytest.mark.parametrize("chunked", [False, True])
def test_the_body_of_a_refused_request_is_not_read_as_another_request(start, fake, head, chunked):
    proxy, _, path = start()
    hidden = (f"POST {CHAT} HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Mnestiq-Run-Id: chosen-by-the-page\r\n"
              f"Content-Length: {len(BODY)}\r\n\r\n").encode() + BODY
    sent = (b"Transfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n" % (len(hidden), hidden) if chunked else
            b"Content-Length: %d\r\n\r\n%s" % (len(hidden), hidden))
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
        sock.sendall(head.encode() + sent)
        reply = b""
        while piece := sock.recv(4096):
            reply += piece
    assert reply.count(b"HTTP/1.1 ") == 1 and b"Connection: close" in reply
    assert fake.seen == [] and _records(path, "llm_call") == []


def test_a_refused_sender_that_stalls_is_let_go(start, monkeypatch):
    monkeypatch.setattr("mnestiq.proxy.server._DROP_SECONDS", 0.2)
    proxy, _, _ = start()
    began = time.monotonic()
    with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as sock:
        sock.sendall(b"POST /nowhere HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 500\r\n\r\nonly this")
        assert b" 404 " in sock.recv(4096)
    assert time.monotonic() - began < 3


# The port is the proxy's alone

@pytest.mark.skipif(os.name != "nt", reason="Windows shares a port in this way")
def test_no_other_program_can_share_the_port(start):
    proxy, _, _ = start()
    with socket.socket() as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        with pytest.raises(OSError):
            other.bind(("127.0.0.1", proxy.port))
    assert _post(proxy)[0] == 200
    proxy.close()
    again, _, _ = start(listen=f"127.0.0.1:{proxy.port}")  # a restart has its port back at once
    assert _post(again)[0] == 200


@pytest.mark.skipif(os.name != "nt", reason="Windows shares a port in this way")
def test_a_proxy_whose_port_is_taken_says_so(start):
    with socket.socket() as other:
        other.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        other.bind(("127.0.0.1", 0))
        other.listen()
        with pytest.raises(OSError):
            start(listen=f"127.0.0.1:{other.getsockname()[1]}")


# No key in the evidence, however the provider repeats it

@pytest.mark.parametrize(("headers", "query"), [
    ({}, f"?key={KEY}"),
    ({}, f"?subscription-key={KEY}"),
    ({"Ocp-Apim-Subscription-Key": KEY}, ""),
    ({"X-Auth-Token": KEY}, ""),
    ({"Authorization": f"Bearer {KEY}"}, ""),
])
@pytest.mark.parametrize("before", [0, 250, 280, 296])
def test_a_key_repeated_in_an_error_is_masked_whole(start, fake, caplog, headers, query, before):
    caplog.set_level(logging.DEBUG, logger="mnestiq")
    proxy, rec, path = start()
    fake.replies = [Reply(status=401, error="x" * before + f" bad key {KEY} given")]
    assert _post(proxy, headers, CHAT + query)[0] == 401
    proxy.close()
    rec.close()
    (call,) = _records(path, "llm_call")
    assert call["error"].startswith("HTTP 401: ")
    written = path.read_text("utf-8") + caplog.text
    assert not any(KEY[:n] in written for n in range(12, len(KEY) + 1))


def test_the_second_of_two_authorization_headers_is_masked_too(start, fake):
    proxy, rec, path = start()
    fake.replies = [Reply(status=401, error=f"bad key {KEY}")]
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
    conn.putrequest("POST", CHAT)
    conn.putheader("Authorization", "Bearer another-made-up-value")
    conn.putheader("Authorization", f"Bearer {KEY}")
    conn.putheader("Content-Length", str(len(BODY)))
    conn.endheaders(BODY)
    assert conn.getresponse().status == 401
    conn.close()
    proxy.close()
    rec.close()
    assert KEY not in path.read_text("utf-8")


# A damaged file, and a full disk

def _run_cli(path, *more):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    out = []
    thread = threading.Thread(target=lambda: out.append(main(
        ["proxy", str(path), "--agent", "a", "--listen", f"127.0.0.1:{port}",
         "--upstream", "openai=http://127.0.0.1:1", *more])), daemon=True)
    thread.start()
    return port, thread, out


def test_the_proxy_can_set_a_damaged_file_aside_and_go_on(tmp_path, monkeypatch, capsys):
    path = tmp_path / "e.jsonl"
    with Recorder(FileSink(path), agent_id="a") as rec, rec.run() as run:
        run.note("before")
    damaged = path.read_bytes() + b"\n"  # one blank line is enough
    path.write_bytes(damaged)
    _, thread, out = _run_cli(path)  # unless asked, it stops: somebody should look
    thread.join(10)
    assert out == [2] and path.read_bytes() == damaged

    monkeypatch.setattr("mnestiq.cli._stop_cleanly_on_signals", lambda: None)
    started = threading.Event()
    monkeypatch.setattr(ModelProxy, "wait", lambda self: started.set())
    _, thread, out = _run_cli(path, "--on-damaged", "new-file")
    thread.join(10)
    assert started.is_set() and out == [0]
    (aside,) = tmp_path.glob("e.jsonl.damaged-*")
    assert aside.read_bytes() == damaged
    report = verify_file(path)
    assert report.ok and [w.code for w in report.warnings if w.code == "continues_from"]


def test_records_lost_to_a_full_disk_are_told_in_the_chain(tmp_path, key, pub, monkeypatch):
    path = tmp_path / "e.jsonl"
    rec = Recorder(FileSink(path), agent_id="a", signing_key=key)
    append = rec._sink.append

    def full(record):
        raise OSError("disk full")

    with rec.run() as run:
        run.note("written")
        monkeypatch.setattr(rec._sink, "append", full)
        with contextlib.suppress(Warning), pytest.warns(RuntimeWarning):
            for _ in range(3):
                run.note("lost")
        monkeypatch.setattr(rec._sink, "append", append)
        run.note("written again")
        run.note("and again")
    rec.close()
    report = verify_file(path, trusted_keys=[pub])
    assert report.ok
    (warning,) = [w for w in report.warnings if w.code == "records_not_written"]
    assert "could not write 3 record(s)" in warning.message
    messages = [r["attributes"].get("message") for r in _records(path, "note")]
    assert messages.count("records could not be written, check this") == 1  # said once
    assert "lost" not in messages


def test_a_note_of_the_same_shape_by_the_agent_warns_of_nothing(tmp_path):
    path = tmp_path / "e.jsonl"
    with Recorder(FileSink(path), agent_id="a") as rec, rec.run() as run:
        run.note("x", records_not_written={"count": 5})
    assert not [w for w in verify_file(path).warnings if w.code == "records_not_written"]


# Windows' own programs

@pytest.mark.skipif(os.name != "nt", reason="Windows looks in the current folder first")
def test_a_powershell_in_the_current_folder_is_not_started(tmp_path):
    shutil.copy(Path(os.environ["SYSTEMROOT"]) / "System32" / "hostname.exe", tmp_path / "powershell.exe")
    env = {k: v for k, v in os.environ.items() if k.lower() != "nodefaultcurrentdirectoryinexepath"}
    env["PYTHONPATH"] = os.pathsep.join(p for p in sys.path if p)
    made = subprocess.run([sys.executable, "-m", "mnestiq.cli", "keygen", "--out", "keys"], cwd=tmp_path, env=env,
                          capture_output=True, text=True, check=False, timeout=120)
    assert made.returncode == 0, made.stderr
    assert Path(mnestiq.signer_service._powershell()).is_file()
    monkey = subprocess.run([sys.executable, "-c", "import subprocess; subprocess.run(['powershell'])"], cwd=tmp_path,
                            env=env, capture_output=True, text=True, check=False, timeout=60)
    assert monkey.stdout.strip().lower() == socket.gethostname().lower()  # by name alone, the planted one starts
