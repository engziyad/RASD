import http.server, os, re
D = "/var/lib/rasd-export/in"; OK = {"192.168.56.129", "192.168.56.131", "192.168.56.132"}
class H(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        n = self.path.strip("/"); left = int(self.headers.get("Content-Length", 0))
        if self.client_address[0] not in OK or not re.fullmatch(r"[\w.-]+\.(zip|tgz)", n): self.send_error(403); return
        with open(os.path.join(D, n), "wb") as f:
            while left:
                b = self.rfile.read(min(left, 1 << 20))
                if not b: break
                f.write(b); left -= len(b)
        self.send_response(201); self.end_headers()
http.server.ThreadingHTTPServer(("192.168.57.5", 8766), H).serve_forever()
