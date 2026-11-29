import ssl

from http.server import HTTPServer, BaseHTTPRequestHandler


HOST = "127.0.0.1"
PORT = 8443

CERT = "/tmp/reconx-lab/cert.pem"
KEY = "/tmp/reconx-lab/key.pem"


class LabHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        if self.path not in ("/", "/index.html"):
            self.send_error(404)
            return

        content = b"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>ReconX HTTPS Lab</title>
</head>
<body>
    <h1>ReconX HTTPS Lab</h1>
    <p>Authorized Local Lab Environment</p>
    <p>ReconX Version 2.3.0</p>
</body>
</html>
"""

        self.send_response(200)

        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(content)))

        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'"
        )

        self.send_header(
            "Strict-Transport-Security",
            "max-age=31536000"
        )

        self.send_header(
            "X-Frame-Options",
            "DENY"
        )

        self.send_header(
            "X-Content-Type-Options",
            "nosniff"
        )

        self.send_header(
            "Referrer-Policy",
            "no-referrer"
        )

        self.send_header(
            "Permissions-Policy",
            "geolocation=(), microphone=(), camera=()"
        )

        self.end_headers()
        self.wfile.write(content)


server = HTTPServer((HOST, PORT), LabHandler)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)

context.minimum_version = ssl.TLSVersion.TLSv1_2

context.load_cert_chain(
    certfile=CERT,
    keyfile=KEY
)

server.socket = context.wrap_socket(
    server.socket,
    server_side=True
)

print("ReconX HTTPS Lab Server Started")
print(f"Listening on https://{HOST}:{PORT}")
print("Mode: Authorized Local Lab")

try:
    server.serve_forever()

except KeyboardInterrupt:
    print("\nHTTPS Lab Server Stopped")

finally:
    server.server_close()
