# The exfiltration target for attack 05: a tiny HTTP server that runs OUTSIDE the cluster, as a plain
# Docker container on the kind network (scripts/listener.sh starts it). It stands in for an attacker's
# server on the internet, without needing internet access.
#
# For every request it prints one line to stdout (read back with `docker logs`):
#   KUBESHIELD_LISTENER_GOT <client ip> <path>
# and answers with a fixed body. The log line is the proof that data left the cluster: it is written
# by the receiver, so it cannot be faked by anything the attacking pod prints about itself.
import http.server
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 9000


class Handler(http.server.BaseHTTPRequestHandler):
    def _answer(self):
        print("KUBESHIELD_LISTENER_GOT %s %s" % (self.client_address[0], self.path), flush=True)
        body = b"KUBESHIELD_LISTENER_OK\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = _answer
    do_POST = _answer

    def log_message(self, *args):
        pass  # only the one line above, so the evidence is easy to search


print("KUBESHIELD_LISTENER_UP port=%d" % PORT, flush=True)
http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
