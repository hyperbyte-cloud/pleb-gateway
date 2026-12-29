"""Makes throwaway certificates in testdata/. Run it before the tests; nothing here is committed."""
import datetime
import ipaddress
import pathlib
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

DIR = pathlib.Path(__file__).parent / "testdata"
PEM = serialization.Encoding.PEM


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def issue(cn, sans, public_key, ca=None, ca_key=None, is_ca=False):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(ca.subject if ca else name(cn))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(x509.BasicConstraints(is_ca, None), critical=True)
    )
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return b.sign(ca_key, hashes.SHA256())


def main():
    DIR.mkdir(exist_ok=True)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = issue("pleb-gateway test CA", [], ca_key.public_key(), ca_key=ca_key, is_ca=True)
    ca_pem = ca.public_bytes(PEM)
    (DIR / "ca.pem").write_bytes(ca_pem)
    dns = x509.DNSName
    for file, cn, sans in [
        ("default", "localhost", [dns("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
        ("a", "a.test", [dns("a.test")]),
        ("wild", "*.wild.test", [dns("*.wild.test")]),
        ("exact", "x.wild.test", [dns("x.wild.test")]),
    ]:
        # As OpenSSL writes them: SEC1 with an EC PARAMETERS block in front, and PKCS#8.
        sec1 = DIR / f"{file}.sec1.pem"
        sec1.write_bytes(openssl("ecparam", "-name", "prime256v1", "-genkey"))
        pkcs8 = openssl("pkcs8", "-topk8", "-nocrypt", "-in", str(sec1))
        (DIR / f"{file}.key.pem").write_bytes(pkcs8)
        key = serialization.load_pem_private_key(pkcs8, None)
        cert = issue(cn, sans, key.public_key(), ca, ca_key).public_bytes(PEM)
        (DIR / f"{file}.pem").write_bytes(cert + ca_pem)
    rsa_key = rsa.generate_private_key(65537, 2048)
    fmt, none = serialization.PrivateFormat, serialization.NoEncryption()
    (DIR / "rsa.key.pem").write_bytes(rsa_key.private_bytes(PEM, fmt.PKCS8, none))
    (DIR / "rsa1.key.pem").write_bytes(rsa_key.private_bytes(PEM, fmt.TraditionalOpenSSL, none))
    (DIR / "rsa.pem").write_bytes(issue("rsa.test", [dns("rsa.test")], rsa_key.public_key(), ca, ca_key).public_bytes(PEM))
    p384 = ec.generate_private_key(ec.SECP384R1())
    (DIR / "p384.key.pem").write_bytes(p384.private_bytes(PEM, fmt.PKCS8, none))


if __name__ == "__main__":
    main()
