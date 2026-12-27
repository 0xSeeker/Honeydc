# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Certificates as a domain has them: LDAPS from an invented internal CA, RDP self-signed. They stay in the data folder
(mode 0600) and are renewed when they run out."""
import datetime
import os
import ssl
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

UTC = datetime.timezone.utc


def _name(cn, world=None):
    parts = [x509.NameAttribute(NameOID.DOMAIN_COMPONENT, p) for p in reversed(world.dns.split("."))] if world else []
    return x509.Name([*parts, x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _build(subject, issuer, key, signer, world, days):
    now = datetime.datetime.now(UTC)
    names = [x509.DNSName(world.fqdn), x509.DNSName(world.dns), x509.DNSName(world.netbios)]
    usage = [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=days // 5))
            .not_valid_after(now + datetime.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(names), False)
            .add_extension(x509.ExtendedKeyUsage(usage), False).sign(signer, hashes.SHA256()))


def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


def _fresh(path, cn):
    try:
        with open(path, "rb") as f:
            c = x509.load_pem_x509_certificate(f.read())
        names = [a.value for a in c.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        return cn in names and c.not_valid_after_utc > datetime.datetime.now(UTC) + datetime.timedelta(days=2)
    except (OSError, ValueError):
        return False


def _write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def ensure(world, data_dir, kind="ldap"):
    """-> path of a PEM file holding the certificate, then its key."""
    folder = os.path.join(data_dir, "cert")
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        if not os.access(folder, os.W_OK):
            raise OSError
    except OSError:
        folder = tempfile.mkdtemp(prefix="honeydc-")
    path = os.path.join(folder, kind + ".pem")
    if not _fresh(path, world.fqdn):
        key, ca = (rsa.generate_private_key(public_exponent=65537, key_size=2048) for _ in range(2))
        if kind == "rdp":                                              # Windows signs this one itself, for six months
            cert = _build(_name(world.fqdn), _name(world.fqdn), key, key, world, 183)
        else:
            cert = _build(_name(world.fqdn), _name("%s-%s-CA" % (world.netbios.lower(), world.host), world), key, ca, world, 365)
        _write(path, cert.public_bytes(serialization.Encoding.PEM) + _pem(key))
    return path


def context(path):
    """Windows Server still accepts TLS 1.0 and RSA key exchange by default, and scanners notice."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.TLSv1
    ctx.load_cert_chain(path)
    return ctx


def public_key(path):
    """The SubjectPublicKey bytes CredSSP binds to."""
    with open(path, "rb") as f:
        cert = x509.load_pem_x509_certificate(f.read())
    return cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
