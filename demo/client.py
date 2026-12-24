"""Minimal end-to-end example using the SDK from this checkout."""
from pathlib import Path
import sys
import time
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk/python"))
from gate152 import Gate  # noqa: E402


def main():
    client = Gate((ROOT / ".local/light/ru/token").read_text().strip(), port=18081)
    recipient = "local-preview"
    rows = ({"level": n, "label": "local"} for n in (12, 48, 96, 240))
    job = client.submit("light.histogram", 1, rows, recipient=recipient, key=str(uuid4()))
    for _ in range(5):
        if job["status"] == "ok":
            if job["result"] != [2, 1, 0, 1]:
                raise RuntimeError("Unexpected histogram")
            print(job["result"])
            return
        time.sleep(1)
        job = client.status(job["operation_id"], recipient=recipient)
    raise SystemExit("Still pending. Check the two gateways and their TLS configuration.")


if __name__ == "__main__":
    main()
