"""Makes throwaway certificates in testdata/. Run it before the tests; nothing here is committed."""
import datetime
import ipaddress
import pathlib
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

DIR = pathlib.Path(__file__).parent.parent / "testdata"
PEM = serialization.Encoding.PEM


def openssl(*args):
    return subprocess.run(["openssl", *args], check=True, capture_output=True).stdout


def name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def issue(cn, sans, public_key, ca=None, ca_key=None, is_ca=False, days=(-1, 90), depth=None, extra=(), digest=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (
        x509.CertificateBuilder()
        .subject_name(name(cn))
        .issuer_name(ca.subject if ca else name(cn))
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=days[0]))
        .not_valid_after(now + datetime.timedelta(days=days[1]))
        .add_extension(x509.BasicConstraints(is_ca, depth), critical=True)
    )
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    for value, critical in extra:
        b = b.add_extension(value, critical)
    return b.sign(ca_key, digest or hashes.SHA256())


def chains(fmt, none):
    """Servers' certificates for tests of the client: chain-NAME.pem with its key, and roots.pem that some lead to."""
    new = {"ec": lambda: ec.generate_private_key(ec.SECP256R1()), "rsa": lambda: rsa.generate_private_key(65537, 2048),
           "p384": lambda: ec.generate_private_key(ec.SECP384R1())}
    use = x509.oid.ExtendedKeyUsageOID
    sans = [x509.DNSName("api.test"), x509.DNSName("*.some.test"), x509.IPAddress(ipaddress.ip_address("10.96.0.1")),
            x509.IPAddress(ipaddress.ip_address("fd00::1"))]
    roots = b""
    usage = lambda sign: x509.KeyUsage(True, False, False, False, False, sign, sign, False, False)

    def save(file, key, *certs):
        (DIR / f"chain-{file}.key.pem").write_bytes(key.private_bytes(PEM, fmt.PKCS8, none))
        (DIR / f"chain-{file}.pem").write_bytes(b"".join(c.public_bytes(PEM) for c in certs))

    for kind in new:
        root_key, middle_key, key = new[kind](), new[kind](), new[kind]()
        root = issue(f"{kind} root", [], root_key.public_key(), ca_key=root_key, is_ca=True, extra=[(usage(True), True)])
        roots += root.public_bytes(PEM)
        middle = issue(f"{kind} middle", [], middle_key.public_key(), root, root_key, is_ca=True, depth=0)
        save(kind, key, issue("api", sans, key.public_key(), root, root_key))
        save(f"{kind}-middle", key, issue("api", sans, key.public_key(), middle, middle_key), middle)
        save(f"{kind}-gap", key, issue("api", sans, key.public_key(), middle, middle_key))
        save(f"{kind}-expired", key, issue("api", sans, key.public_key(), root, root_key, days=(-9, -1)))
        save(f"{kind}-early", key, issue("api", sans, key.public_key(), root, root_key, days=(1, 9)))
        save(f"{kind}-usage", key, issue("api", sans, key.public_key(), root, root_key, extra=[(x509.ExtendedKeyUsage([use.CLIENT_AUTH]), False)]))
        save(f"{kind}-both", key, issue("api", sans, key.public_key(), root, root_key, extra=[(x509.ExtendedKeyUsage([use.CLIENT_AUTH, use.SERVER_AUTH]), False)]))
        # Somebody with an ordinary certificate who signs another, one who may sign but not that deep, and two who may not.
        save(f"{kind}-forged", key, issue("api", sans, key.public_key(), issue("api", sans, middle_key.public_key(), root, root_key), middle_key),
             issue("api", sans, middle_key.public_key(), root, root_key))
        third_key = new[kind]()
        third = issue(f"{kind} third", [], third_key.public_key(), middle, middle_key, is_ca=True)
        save(f"{kind}-deep", key, issue("api", sans, key.public_key(), third, third_key), third, middle)
        weak = issue(f"{kind} weak", [], middle_key.public_key(), root, root_key, is_ca=True, extra=[(usage(False), True)])
        save(f"{kind}-weak", key, issue("api", sans, key.public_key(), weak, middle_key), weak)
        strange = issue("api", sans, key.public_key(), root, root_key, extra=[(x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), b"x"), True)])
        save(f"{kind}-strange", key, strange)
        # The right names, but other keys.
        false_key = new[kind]()
        save(f"{kind}-false", key, issue("api", sans, key.public_key(), issue(f"{kind} root", [], false_key.public_key(), ca_key=false_key, is_ca=True), false_key))
        if kind == "p384":
            for digest in (hashes.SHA384(), hashes.SHA512()):
                save(f"p384-{digest.name}", key, issue("api", sans, key.public_key(), root, root_key, digest=digest))
            # As Let's Encrypt has it: a P-256 key, signed by a P-384 one with SHA-384.
            small = new["ec"]()
            save("small", small, issue("api", sans, small.public_key(), middle, middle_key, digest=hashes.SHA384()), middle)
        if kind == "rsa":
            for digest in (hashes.SHA384(), hashes.SHA512()):
                save(f"rsa-{digest.name}", key, issue("api", sans, key.public_key(), root, root_key, digest=digest))
            mixed = new["ec"]()
            save("mixed", mixed, issue("api", sans, mixed.public_key(), root, root_key))
    alone = new["ec"]()
    own = issue("alone", sans, alone.public_key(), ca_key=alone)
    save("alone", alone, own)
    (DIR / "roots.pem").write_bytes(roots + own.public_bytes(PEM))


def main():
    DIR.mkdir(exist_ok=True)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = issue("pleb-gateway test CA", [], ca_key.public_key(), ca_key=ca_key, is_ca=True)
    ca_pem = ca.public_bytes(PEM)
    (DIR / "ca.pem").write_bytes(ca_pem)
    (DIR / "ca.key.pem").write_bytes(ca_key.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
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
    for file, bits in [("small", 1024), ("rsa3072", 3072)]:
        k = rsa.generate_private_key(65537, bits)
        (DIR / f"{file}.key.pem").write_bytes(k.private_bytes(PEM, fmt.PKCS8, none))
        (DIR / f"{file}.pem").write_bytes(issue(f"{file}.test", [dns(f"{file}.test")], k.public_key(), ca, ca_key).public_bytes(PEM))
    chains(fmt, none)
    p384 = ec.generate_private_key(ec.SECP384R1())
    (DIR / "p384.key.pem").write_bytes(p384.private_bytes(PEM, fmt.PKCS8, none))


if __name__ == "__main__":
    main()
