"""Serves the file json of the folder argv[1] over HTTPS on a free port of 127.0.0.1, and writes the port
to the file port there."""

import http.server
import os
import ssl
import sys

folder = sys.argv[1]
with open(f"{folder}/json", "rb") as file:
    FEED = file.read()


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", str(len(FEED)))
        self.end_headers()
        self.wfile.write(FEED)


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(f"{folder}/tls/server.crt", f"{folder}/tls/server.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
with open(f"{folder}/port.new", "w") as file:
    file.write(str(server.server_address[1]))
os.rename(f"{folder}/port.new", f"{folder}/port")
server.serve_forever()
