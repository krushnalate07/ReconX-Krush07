
from http.server import BaseHTTPRequestHandler
from http.server import HTTPServer
from itertools import cycle


BACKENDS = cycle([
    "Backend-A",
    "Backend-B",
    "Backend-C"
])


class LoadBalancerHandler(BaseHTTPRequestHandler):

    def do_GET(self):

        backend = next(BACKENDS)

        self.send_response(200)

        self.send_header(
            "Content-Type", "text/html"
        )

        self.send_header(
            "X-ReconX-Lab-Mode", "Simulation"
        )

        self.send_header(
            "X-ReconX-Lab-Backend", backend
        )

        self.send_header(
            "X-ReconX-Lab-Algorithm", "Round-Robin"
        )

        self.end_headers()

        body = f"""
        <html>
        <head>
            <title>ReconX Load Balancer Lab</title>
        </head>
        <body>
            <h1>ReconX Load Balancer Lab</h1>
            <p>Selected Backend: {backend}</p>
            <p>Algorithm: Round Robin</p>
        </body>
        </html>
        """

        self.wfile.write(body.encode())


server = HTTPServer(
    ("127.0.0.1", 8081),
    LoadBalancerHandler
)

print("ReconX Load Balancer Lab Running")
print("URL: http://127.0.0.1:8081")
print("Algorithm: Round Robin")
print("Simulated Backends: 3")

server.serve_forever()
