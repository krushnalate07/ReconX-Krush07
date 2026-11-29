
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer


class WAFLabHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        self.send_response(200)

        self.send_header(
            "Content-Type", "text/html"
        )

        self.send_header(
            "X-ReconX-Lab-WAF", "Enabled"
        )

        self.send_header(
            "X-ReconX-Lab-Mode", "Simulation"
        )

        self.end_headers()

        self.wfile.write(
            b"<html>"
            b"<head><title>ReconX WAF Lab</title></head>"
            b"<body>"
            b"<h1>ReconX WAF Testing Lab</h1>"
            b"<p>Simulated WAF Environment</p>"
            b"</body>"
            b"</html>"
        )


server = HTTPServer(
    ("127.0.0.1", 8080),
    WAFLabHandler
)

print("ReconX WAF Lab Running")
print("URL: http://127.0.0.1:8080")
print("Mode: Simulated WAF")

server.serve_forever()
