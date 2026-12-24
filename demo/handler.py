"""Synthetic 8-bit levels. This example only runs next to the Foreign gate."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json


class Histogram(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/histogram":
            self.send_error(404)
            return
        try:
            job = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if (set(job) != {"operation_id", "operation", "version", "rows"}
                    or job["operation"] != "light.histogram" or job["version"] != 1):
                raise ValueError
            bins = [0, 0, 0, 0]
            for row in job["rows"]:
                value = row["level"]
                if set(row) != {"level"} or type(value) is not int or not 0 <= value <= 255:
                    raise ValueError
                bins[value // 64] += 1
        except (TypeError, KeyError, ValueError):
            self.send_error(400)
            return
        data = json.dumps({"result": bins}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9101), Histogram).serve_forever()
