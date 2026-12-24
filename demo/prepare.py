"""Make local, short-lived test identities. Never print or commit the secrets."""
import argparse
import os
from pathlib import Path
import secrets
import shutil
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1] / ".local/light"
OPENSSL = shutil.which("openssl") or r"C:\Program Files\Git\usr\bin\openssl.exe"


def prepare(renew):
    os.umask(0o077)
    ROOT.mkdir(parents=True, exist_ok=True)
    ROOT.chmod(0o700)
    for name in ("ru", "foreign"):
        directory = ROOT / name
        directory.mkdir(exist_ok=True)
        directory.chmod(0o755)
        for secret in (["db.key", "token"] if name == "ru" else ["db.key"]):
            file = directory / secret
            if not file.exists():
                with file.open("x", encoding="ascii") as output:
                    output.write(secrets.token_hex(32))
                file.chmod(0o444)

    if not renew and (ROOT / "foreign/ru.pem").is_file():
        print("Using existing demo identities. Use --renew after stopping the demo to replace TLS files.")
        return

    with TemporaryDirectory(dir=ROOT) as temp:
        def openssl(*args):
            subprocess.run([OPENSSL, *args], cwd=temp, check=True)

        def publish(source, destination):
            target = ROOT / destination
            if target.exists():
                target.chmod(0o600)
            shutil.copyfile(Path(temp) / source, target)
            target.chmod(0o444)

        key_options = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
        openssl("req", "-new", "-x509", *key_options, "-subj", "/CN=light-demo-ca",
                "-keyout", "ca.key", "-out", "ca.pem", "-days", "7",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for role, usage in (("ru", "clientAuth"), ("foreign", "serverAuth")):
            (Path(temp) / "extensions").write_text(
                f"subjectAltName=DNS:{role}\nextendedKeyUsage={usage}\n"
                "keyUsage=critical,digitalSignature\nbasicConstraints=CA:FALSE\n")
            openssl("req", "-new", *key_options, "-subj", f"/CN={role}",
                    "-keyout", f"{role}.key", "-out", "request.csr")
            openssl("x509", "-req", "-in", "request.csr", "-days", "7",
                    "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
                    "-extfile", "extensions", "-out", f"{role}.pem")
        for role in ("ru", "foreign"):
            publish("ca.pem", f"{role}/ca.pem")
            publish(f"{role}.key", f"{role}/key.pem")
            publish(f"{role}.pem", f"{role}/cert.pem")
        publish("ru.pem", "foreign/ru.pem")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--renew", action="store_true", help="Replace only the demo TLS identities")
    prepare(parser.parse_args().renew)
