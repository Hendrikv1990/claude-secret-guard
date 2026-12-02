"""Output that arrives as a stream from an API endpoint (chunked HTTP, server-sent events).

The hooks see two kinds of streams:
  * background Bash commands: piped through `redact --stream`, which masks line by line as data arrives;
  * MCP tools: the MCP client collects the stream and the hook receives the finished result (covered in
    test_structured.py and test_guard.py by feeding complete payloads).

This file tests the first kind end to end: a real chunked HTTP response, a secret split across chunks, and
curl -N piped into redact --stream the way guard.wrap_background does it.
"""

import http.server
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REDACT = os.path.join(HERE, "..", "bin", "redact")
SECRET = "tok_" + "9f8a7b6c5d4e3f2a1b0c9d8e"
GAP = 0.4  # seconds between chunks


def chunk(data):
    return f"{len(data):x}\r\n".encode() + data + b"\r\n"


def make_handler(pieces):
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            try:
                for p in pieces:
                    self.wfile.write(chunk(p))
                    self.wfile.flush()
                    time.sleep(GAP)
                self.wfile.write(b"0\r\n\r\n")
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, *a):
            pass

    return Handler


@unittest.skipUnless(shutil.which("curl"), "curl is needed for the streaming test")
class StreamedEndpointTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.mkdir(os.path.join(self.tmp.name, ".git"))
        with open(os.path.join(self.tmp.name, ".env"), "w") as f:
            f.write(f"SERVICE_API_TOKEN={SECRET}\n")
        self.env = dict(os.environ, HOME=self.tmp.name, SECRET_GUARD_CONFIG=os.path.join(self.tmp.name, "cfg"))

    def tearDown(self):
        self.tmp.cleanup()

    def serve(self, pieces):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(pieces))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.shutdown)
        self.addCleanup(server.server_close)
        return f"http://127.0.0.1:{server.server_address[1]}/stream"

    def run_pipeline(self, url):
        """curl -sN URL | redact --stream. Returns (lines with arrival times, stderr)."""
        curl = subprocess.Popen(["curl", "-sN", url], stdout=subprocess.PIPE)
        redact = subprocess.Popen([sys.executable, REDACT, "--stream", "--cwd", self.tmp.name],
                                  stdin=curl.stdout, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env=self.env, text=True)
        curl.stdout.close()
        start, got = time.time(), []
        for line in redact.stdout:
            got.append((time.time() - start, line))
        redact.wait(timeout=10)
        curl.wait(timeout=10)
        err = redact.stderr.read()
        redact.stdout.close()
        redact.stderr.close()
        return got, err

    def test_secret_split_across_chunks_is_masked(self):
        half = len(SECRET) // 2
        pieces = [b"data: start\n",
                  b"data: token=" + SECRET[:half].encode(),   # secret begins in this chunk...
                  SECRET[half:].encode() + b"\n",             # ...and ends in the next one
                  b"data: done\n"]
        got, err = self.run_pipeline(self.serve(pieces))
        text = "".join(line for _, line in got)
        self.assertNotIn(SECRET, text)
        self.assertNotIn(SECRET[:half], text)
        self.assertIn("data: token=«SERVICE_API_TOKEN»", text)
        self.assertIn("data: done", text)
        self.assertEqual(err, "")

    def test_output_is_streamed_not_held_back_until_the_end(self):
        pieces = [b"data: first\n", b"data: second\n", b"data: third\n", b"data: fourth\n"]
        got, _ = self.run_pipeline(self.serve(pieces))
        self.assertEqual([l for _, l in got], [f"data: {w}\n" for w in ("first", "second", "third", "fourth")])
        total = GAP * (len(pieces) - 1)
        self.assertLess(got[0][0], total * 0.6, "first line should arrive long before the stream ends")

    def test_ndjson_and_json_secret_masked_as_it_arrives(self):
        pieces = [b'{"id":1,"password":"', b'hunter2pass"}\n', b'{"id":2,"note":"' + SECRET.encode() + b'"}\n']
        got, _ = self.run_pipeline(self.serve(pieces))
        text = "".join(l for _, l in got)
        self.assertNotIn(SECRET, text)
        self.assertIn("«SERVICE_API_TOKEN»", text)


if __name__ == "__main__":
    unittest.main()
