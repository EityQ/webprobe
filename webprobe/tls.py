"""TLS certificate inspection.

Connects once, reads the presented certificate and reports issuer,
subject, subject alternative names, expiry, negotiated protocol and
whether the certificate actually matches the hostname. Verification
runs with the system trust store; if it fails, the certificate is
still collected (without trusting it) so the report can say why.
"""

import datetime
import os
import socket
import ssl
import tempfile
import urllib.parse

from . import _http

EXPIRY_WARNING_DAYS = 30
_WEAK_PROTOCOLS = ("SSLv2", "SSLv3", "TLSv1", "TLSv1.1")


def parse_target(target):
    """Accept a URL or host[:port] and return (host, port)."""
    target = target.strip()
    if "://" in target:
        parts = urllib.parse.urlsplit(target)
        if parts.scheme != "https":
            raise ValueError(
                "tls needs an https:// URL or a host, got: %s" % target)
        if not parts.hostname:
            raise ValueError("URL has no host: %s" % target)
        return parts.hostname, parts.port or 443
    host, sep, port = target.rpartition(":")
    if sep and port.isdigit():
        if not host:
            raise ValueError("missing host in target: %s" % target)
        return host, int(port)
    if not target or "/" in target or " " in target:
        raise ValueError("expected a hostname or https:// URL, got: %s"
                         % target)
    return target, 443


def _flatten_name(name):
    """ssl cert subject/issuer tuples -> {key: value}."""
    flat = {}
    for rdn in name or ():
        for key, value in rdn:
            flat[key] = value
    return flat


def hostname_matches(hostname, san_names, common_name=None):
    """True if hostname is covered by the SAN list (or legacy CN).

    A wildcard covers exactly one label: *.example.com matches
    www.example.com, not example.com and not a.b.example.com.
    """
    hostname = hostname.lower().rstrip(".")
    candidates = [name.lower().rstrip(".") for name in san_names]
    if not candidates and common_name:
        candidates = [common_name.lower().rstrip(".")]
    for candidate in candidates:
        if candidate == hostname:
            return True
        if candidate.startswith("*."):
            suffix = candidate[1:]  # ".example.com"
            if hostname.endswith(suffix):
                label = hostname[:-len(suffix)]
                if label and "." not in label:
                    return True
    return False


def parse_cert_time(value):
    """Parse ssl's 'Jun  1 12:00:00 2027 GMT' style timestamps."""
    if isinstance(value, datetime.datetime):
        return value
    return datetime.datetime.strptime(
        value, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc)


def days_until(not_after, now=None):
    """Whole days from now until the certificate expiry moment."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=datetime.timezone.utc)
    delta = parse_cert_time(not_after) - now
    return delta.days


def summarize_cert(cert, hostname, protocol=None, cipher=None, now=None):
    """Turn an ssl getpeercert() dict into a report dict + findings."""
    subject = _flatten_name(cert.get("subject"))
    issuer = _flatten_name(cert.get("issuer"))
    san = [value for kind, value in cert.get("subjectAltName", ())
           if kind == "DNS"]
    not_after = cert.get("notAfter")
    remaining = days_until(not_after, now=now) if not_after else None
    matches = hostname_matches(hostname, san, subject.get("commonName"))

    findings = []

    def add(severity, title, detail):
        findings.append(_http.finding("tls", severity, title, detail))

    if remaining is not None and remaining < 0:
        add("high", "Certificate has expired",
            "Expired %d day(s) ago (notAfter %s)." % (-remaining, not_after))
    elif remaining is not None and remaining <= EXPIRY_WARNING_DAYS:
        add("medium", "Certificate expires soon",
            "%d day(s) left (notAfter %s); renew before it lapses."
            % (remaining, not_after))
    if not matches:
        add("high", "Certificate does not match hostname",
            "No SAN (or CN) covers %s; covered names: %s."
            % (hostname, ", ".join(san) or subject.get("commonName")
               or "(none)"))
    if protocol in _WEAK_PROTOCOLS:
        add("medium", "Weak TLS protocol negotiated",
            "Negotiated %s; TLS 1.2 or newer should be the floor."
            % protocol)
    if subject and subject == issuer:
        add("medium", "Self-signed certificate",
            "Issuer and subject are identical, so no public CA vouches "
            "for this certificate.")

    return {
        "hostname": hostname,
        "subject": subject,
        "issuer": issuer,
        "san": san,
        "not_before": cert.get("notBefore"),
        "not_after": not_after,
        "days_remaining": remaining,
        "expired": remaining is not None and remaining < 0,
        "hostname_match": matches,
        "protocol": protocol,
        "cipher": cipher,
        "findings": findings,
    }


def _decode_der(der_bytes):
    """Decode a DER certificate via a temp PEM file (stdlib only)."""
    pem = ssl.DER_cert_to_PEM_cert(der_bytes)
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "w") as file:
            file.write(pem)
        # Private but stable stdlib helper; the only stdlib way to
        # decode a certificate that failed verification.
        return ssl._ssl._test_decode_cert(path)
    finally:
        os.unlink(path)


def inspect_tls(target, timeout=_http.DEFAULT_TIMEOUT):
    """Connect to target (URL or host[:port]) and inspect its cert."""
    host, port = parse_target(target)
    context = ssl.create_default_context()
    verification_error = None
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                protocol = tls_sock.version()
                cipher = tls_sock.cipher()[0] if tls_sock.cipher() else None
    except ssl.SSLCertVerificationError as exc:
        verification_error = str(exc)
        # Reconnect without verification purely to read the cert.
        unverified = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((host, port),
                                          timeout=timeout) as sock:
                with unverified.wrap_socket(sock,
                                            server_hostname=host) as tls_sock:
                    der = tls_sock.getpeercert(binary_form=True)
                    protocol = tls_sock.version()
                    cipher = (tls_sock.cipher()[0]
                              if tls_sock.cipher() else None)
        except OSError as retry_exc:
            raise _http.FetchError("could not connect to %s:%d: %s"
                                   % (host, port, retry_exc))
        cert = _decode_der(der) if der else {}
    except (OSError, ssl.SSLError) as exc:
        raise _http.FetchError("could not connect to %s:%d: %s"
                               % (host, port, exc))

    result = summarize_cert(cert, host, protocol=protocol, cipher=cipher)
    result["host"] = host
    result["port"] = port
    result["verified"] = verification_error is None
    if verification_error:
        result["findings"].insert(0, _http.finding(
            "tls", "high", "Certificate verification failed",
            verification_error))
    return result
