"""Copy each backup to S3-compatible storage, sealed (sprint M3 phase 4c).

Any S3 API works (AWS, Cloudflare R2, Backblaze B2, MinIO, Wasabi): requests
are signed with AWS Signature Version 4 and addressed path-style
(``<endpoint>/<bucket>/<key>``), which every one of them accepts. Only a sealed
archive is ever uploaded (``sealing``): with no passphrase set there is no
upload at all, never a plaintext one.

Settings (Settings -> Retention & Limits, or the environment):
VIGIL_BACKUP_S3_URL, VIGIL_BACKUP_S3_BUCKET, VIGIL_BACKUP_S3_REGION,
VIGIL_BACKUP_S3_ACCESS_KEY, VIGIL_BACKUP_S3_SECRET_KEY, VIGIL_BACKUP_PASSPHRASE.
"""
from __future__ import annotations

import hashlib
import html
import hmac
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

import requests
from requests.adapters import HTTPAdapter

UNSIGNED = "UNSIGNED-PAYLOAD"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
TIMEOUT = (10, 600)
SEALED_RE = re.compile(r"^vigil-\d{8}T\d{6}Z\.tar\.gz\.enc$")


class OffsiteError(Exception):
    """What went wrong with the storage. *status* is its HTTP answer, if it gave one."""

    def __init__(self, message: str, status: int = 0):
        super().__init__(message)
        self.status = status


def _refused(what: str, resp) -> OffsiteError:
    """Its error code, but not its text: the address may be anything's."""
    code = re.search(r"<Code>(\w{1,60})</Code>", resp.text or "")
    return OffsiteError(f"{what} refused: HTTP {resp.status_code}"
                        + (f" {code.group(1)}" if code else ""), resp.status_code)


def _hmac(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode(), hashlib.sha256).digest()


def sign(method: str, url: str, *, region: str, access_key: str, secret_key: str,
         payload_hash: str = UNSIGNED, headers: dict | None = None, service: str = "s3",
         now: datetime | None = None) -> dict:
    """The headers that sign one request (SigV4). `url` carries the query
    string, if any; `headers` are extra headers to sign as well."""
    now = now or datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = now.strftime("%Y%m%d")
    parts = urlsplit(url)
    signed = {"host": parts.netloc, "x-amz-date": amz_date}
    if service == "s3":
        signed["x-amz-content-sha256"] = payload_hash
    for k, v in (headers or {}).items():
        signed[k.lower()] = v.strip()
    query = "&".join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}"
        for k, v in sorted(_query_pairs(parts.query)))
    names = sorted(signed)
    canonical = "\n".join([
        method,
        quote(parts.path or "/", safe="/-_.~"),
        query,
        "".join(f"{n}:{signed[n]}\n" for n in names),
        ";".join(names),
        payload_hash,
    ])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_key).encode(), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    out = {k: v for k, v in signed.items() if k != "host"}
    out["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
                            f"SignedHeaders={';'.join(names)}, Signature={signature}")
    return out


def _query_pairs(query: str):
    from urllib.parse import unquote
    for part in filter(None, query.split("&")):
        k, _, v = part.partition("=")
        yield unquote(k), unquote(v)


def presign(method: str, url: str, *, region: str, access_key: str, secret_key: str,
            expires: int = 900, service: str = "s3", headers: dict | None = None,
            now: datetime | None = None) -> str:
    """A URL that authorizes itself, in the query string (vbk.1).

    The point is who does *not* get the secret: a volume-backup part URL is
    handed to a host over the agent channel, and everything the bearer needs
    to PUT that one part is in the URL — and nothing more. Same SigV4 as
    `sign()`, with the credential moved into the parameters S3 requires
    (X-Amz-*), the payload declared UNSIGNED, and only `host` signed."""
    now = now or datetime.now(timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = now.strftime("%Y%m%d")
    scope = f"{day}/{region}/{service}/aws4_request"
    names = sorted({"host", *(k.lower() for k in (headers or {}))})
    parts = urlsplit(url)
    params = list(_query_pairs(parts.query)) + [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", f"{access_key}/{scope}"),
        ("X-Amz-Date", amz_date),
        ("X-Amz-Expires", str(int(expires))),
        ("X-Amz-SignedHeaders", ";".join(names)),
    ]
    query = "&".join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in sorted(params))
    signed_headers = f"host:{parts.netloc}\n" + "".join(
        f"{k.lower()}:{str(v).strip()}\n" for k, v in (headers or {}).items())
    canonical = "\n".join([
        method,
        quote(parts.path or "/", safe="/-_.~"),
        query,
        signed_headers,
        ";".join(names),
        UNSIGNED,
    ])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_key).encode(), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return (f"{parts.scheme}://{parts.netloc}{quote(parts.path or '/', safe='/-_.~')}"
            f"?{query}&X-Amz-Signature={signature}")


class _Pinned(HTTPAdapter):
    """Connects to the very address that was checked. Looking the name up again could
    give another one. The certificate is still checked against the name."""

    def __init__(self, check):
        self._check = check
        super().__init__()

    def add_headers(self, request, **kwargs):
        request.headers["Host"] = urlsplit(request.url).netloc

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        where, how = super().build_connection_pool_key_attributes(request, verify, cert)
        name, secure = where["host"], where["scheme"] == "https"
        where["host"] = self._check(name, where["port"] or (443 if secure else 80))
        if secure:
            how.update(server_hostname=name, assert_hostname=name)
        return where, how


class Bucket:
    """*check(host, port)* returns the address to connect to, or raises: for an
    endpoint that somebody other than an instance admin typed in."""

    def __init__(self, url, bucket, region, access_key, secret_key, check=None):
        if not re.fullmatch(r"https?://[^/\s]+/?", url or ""):
            raise OffsiteError("VIGIL_BACKUP_S3_URL must be a bare endpoint, e.g. https://s3.eu-west-1.amazonaws.com")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]", bucket or ""):
            raise OffsiteError("VIGIL_BACKUP_S3_BUCKET is not a valid bucket name")
        self.base = url.rstrip("/") + "/" + bucket
        self.http = requests
        if check:
            self.http = requests.Session()
            for scheme in ("https://", "http://"):
                self.http.mount(scheme, _Pinned(check))
        self.creds = dict(region=region or "us-east-1", access_key=access_key, secret_key=secret_key)

    def _url(self, key="", query=""):
        return self.base + ("/" + quote(key, safe="/-_.~") if key else "/") + (f"?{query}" if query else "")

    def put_file(self, key: str, path: Path):
        url = self._url(key)
        headers = sign("PUT", url, **self.creds)
        with open(path, "rb") as fh:
            r = self.http.put(url, data=fh, headers={**headers, "Content-Length": str(path.stat().st_size)},
                             timeout=TIMEOUT)
        if r.status_code >= 300:
            raise OffsiteError(f"upload refused: HTTP {r.status_code} {r.text[:300]}")

    def list_keys(self, prefix="vigil-") -> list[str]:
        url = self._url(query=f"list-type=2&prefix={quote(prefix, safe='')}")
        r = self.http.get(url, headers=sign("GET", url, payload_hash=EMPTY_SHA256, **self.creds), timeout=TIMEOUT)
        if r.status_code >= 300:
            raise OffsiteError(f"listing refused: HTTP {r.status_code} {r.text[:300]}")
        # The keys alone, read without an XML parser: nothing in this answer
        # needs one, and a parser is attack surface (entity expansion) for a
        # response from a host the operator typed in.
        return [html.unescape(k) for k in re.findall(r"<Key>([^<]{1,1024})</Key>", r.text)]

    def delete(self, key: str):
        url = self._url(key)
        r = self.http.delete(url, headers=sign("DELETE", url, payload_hash=EMPTY_SHA256, **self.creds),
                            timeout=TIMEOUT)
        if r.status_code >= 300 and r.status_code != 404:
            raise _refused("delete", r)

    # Multipart uploads for volume backups (vbk.1): the server starts the
    # upload and mints presigned part URLs; the agent never sees these
    # credentials, only the URLs. ETags come back from the agent and are
    # escaped into the complete body below.

    def create_multipart(self, key: str) -> str:
        url = self._url(key, query="uploads")
        r = self.http.post(url, headers=sign("POST", url, payload_hash=EMPTY_SHA256, **self.creds),
                          timeout=TIMEOUT, allow_redirects=False)
        if r.status_code >= 300:
            raise _refused("multipart start", r)
        match = re.search(r"<UploadId>([^<]{1,256})</UploadId>", r.text)
        if not match:
            raise OffsiteError("the endpoint did not hand back an upload id")
        return html.unescape(match.group(1))

    def presign_part(self, key: str, upload_id: str, part_number: int,
                     expires: int = 3600) -> str:
        url = self._url(key, query=f"partNumber={int(part_number)}"
                                   f"&uploadId={quote(upload_id, safe='')}")
        return presign("PUT", url, expires=expires, **self.creds)

    def complete_multipart(self, key: str, upload_id: str,
                           parts: list[tuple[int, str]]) -> None:
        body = ("<CompleteMultipartUpload>"
                + "".join(f"<Part><PartNumber>{n}</PartNumber><ETag>{html.escape(etag)}</ETag></Part>"
                          for n, etag in parts)
                + "</CompleteMultipartUpload>").encode()
        url = self._url(key, query=f"uploadId={quote(upload_id, safe='')}")
        headers = sign("POST", url, payload_hash=hashlib.sha256(body).hexdigest(),
                       headers={"content-type": "application/xml"}, **self.creds)
        r = self.http.post(url, data=body, headers=headers, timeout=TIMEOUT, allow_redirects=False)
        if r.status_code >= 300:
            raise _refused("multipart complete", r)
        if "<Error" in r.text:      # S3 may only find out after it has said 200
            raise _refused("multipart complete", r)

    def presign_get(self, key: str, expires: int = 3600) -> str:
        return presign("GET", self._url(key), expires=expires, **self.creds)

    def size(self, key: str) -> int | None:
        """How many bytes the storage has under *key*; None when it has no such file."""
        url = self._url(key)
        r = self.http.head(url, headers=sign("HEAD", url, payload_hash=EMPTY_SHA256, **self.creds),
                          timeout=TIMEOUT, allow_redirects=False)
        if r.status_code == 404:
            return None
        if r.status_code != 200:
            raise _refused("checking the file", r)
        return int(r.headers.get("Content-Length") or 0)

    def open(self, key: str):
        """The file as a stream to read from. The caller closes it."""
        url = self._url(key)
        r = self.http.get(url, headers={
            **sign("GET", url, payload_hash=EMPTY_SHA256, **self.creds),
            "Accept-Encoding": "identity"}, timeout=TIMEOUT, allow_redirects=False, stream=True)
        if r.status_code != 200:
            r.close()
            raise OffsiteError(f"download refused: HTTP {r.status_code}", r.status_code)
        return r

    def abort_multipart(self, key: str, upload_id: str) -> None:
        url = self._url(key, query=f"uploadId={quote(upload_id, safe='')}")
        r = self.http.delete(url, headers=sign("DELETE", url, payload_hash=EMPTY_SHA256, **self.creds),
                            timeout=TIMEOUT, allow_redirects=False)
        if r.status_code >= 300 and r.status_code != 404:
            raise _refused("multipart abort", r)


def configured() -> bool:
    from .config import setting
    return bool(setting("VIGIL_BACKUP_S3_URL") and setting("VIGIL_BACKUP_S3_BUCKET"))


def copy_offsite(archive: Path, keep) -> str:
    """Seal `archive`, upload it, prune old sealed copies. Returns the key."""
    from . import sealing
    from .config import setting

    passphrase = setting("VIGIL_BACKUP_PASSPHRASE") or ""
    if not passphrase:
        raise OffsiteError("Set a backup passphrase before copying off-site: an archive holds every key "
                           "this install has, and it is never uploaded unencrypted.")
    bucket = Bucket(setting("VIGIL_BACKUP_S3_URL"), setting("VIGIL_BACKUP_S3_BUCKET"),
                    setting("VIGIL_BACKUP_S3_REGION"), setting("VIGIL_BACKUP_S3_ACCESS_KEY") or "",
                    setting("VIGIL_BACKUP_S3_SECRET_KEY") or "")
    sealed = archive.with_name(archive.name + ".enc.partial")
    key = archive.name + ".enc"
    try:
        sealing.seal(archive, sealed, passphrase)
        bucket.put_file(key, sealed)
    finally:
        sealed.unlink(missing_ok=True)
    if isinstance(keep, int) and keep >= 1:
        ours = sorted((k for k in bucket.list_keys() if SEALED_RE.match(k)), reverse=True)
        for old in ours[keep:]:
            bucket.delete(old)
    return key
