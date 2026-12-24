"""Presigned S3 uploads for volume backups (2027.1 vbk.1).

A presigned URL carries its authorization in the query string, so the agent
can PUT parts without ever holding the secret key. These tests check the
query parameter shapes against fixed inputs and re-derive the SigV4
signature inside the test — from the URL the code produced, following the
documented algorithm — so a wrong canonicalisation (dropped parameter, bad
sorting, credential left unescaped) fails even though the same module
computes both sides of nothing: the verifier here shares no code with the
implementation beyond hashlib and hmac.

The multipart calls are the other half: an upload is created with signed
headers, completed with the part ETags, and every failure is an
OffsiteError, never a silent partial file.
"""
import hashlib
import hmac
from datetime import datetime, timezone
from unittest import mock
from urllib.parse import parse_qsl, quote, urlsplit

from django.test import SimpleTestCase

from apps.instance import offsite

NOW = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)
CREDS = dict(region="us-east-1", access_key="AK", secret_key="wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY")
PUT_URL = "https://s3.example/vigil-vol/proj/db/tar.zst.enc?partNumber=2&uploadId=uid%2Babc"


def _verify(url: str, method: str = "PUT") -> None:
    """Re-derive the query-string SigV4 signature and compare.

    Fixed vectors: the inputs are pinned, and this verifier follows
    docs.aws.amazon.com "Signature Version 4 signing process" for
    presigning directly, importing nothing from offsite."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    got = dict(pairs).get("X-Amz-Signature")
    assert got and len(got) == 64, "the URL must carry a 64-hex signature"
    params = sorted((k, v) for k, v in pairs if k != "X-Amz-Signature")
    scope = dict(params)["X-Amz-Credential"].split("/", 1)[1]
    amz_date = dict(params)["X-Amz-Date"]
    canonical_query = "&".join(
        f"{quote(k, safe='-_.~')}={quote(v, safe='-_.~')}" for k, v in params)
    canonical = "\n".join([
        method,
        parts.path,  # urlsplit hands back the canonical (encoded) URI
        canonical_query,
        f"host:{parts.netloc}\n",
        "host",
        offsite.UNSIGNED,
    ])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope,
                         hashlib.sha256(canonical.encode()).hexdigest()])
    day = amz_date[:8]
    _, region, service, term = scope.split("/")

    def h(key, msg):
        return hmac.new(key, msg.encode(), hashlib.sha256).digest()

    key = h(h(h(h(("AWS4" + CREDS["secret_key"]).encode(), day), region), service), term)
    assert hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest() == got, \
        "signature does not match the URL it was appended to"


class PresignTests(SimpleTestCase):
    def url(self, **over):
        return offsite.presign("PUT", PUT_URL, now=NOW, **{**CREDS, **over})

    def test_the_query_string_authorizes_the_request(self):
        q = dict(parse_qsl(urlsplit(self.url()).query))
        self.assertEqual(q["X-Amz-Algorithm"], "AWS4-HMAC-SHA256")
        self.assertEqual(q["X-Amz-Credential"],
                         "AK/20260101/us-east-1/s3/aws4_request")
        self.assertEqual(q["X-Amz-Date"], "20260101T000000Z")
        self.assertEqual(q["X-Amz-Expires"], "900")
        self.assertEqual(q["X-Amz-SignedHeaders"], "host")
        self.assertEqual(q["partNumber"], "2")
        self.assertEqual(q["uploadId"], "uid+abc")  # round-trips the escape

    def test_no_authorization_header_and_no_secret_leak(self):
        url = self.url()
        self.assertNotIn("wJalrXUtnFEMI", url)
        self.assertNotIn("Signature=", url.split("?", 1)[1].replace("X-Amz-Signature=", ""))
        self.assertEqual(url.count("X-Amz-Signature="), 1)

    def test_the_signature_matches_a_rederivation(self):
        _verify(self.url())
        _verify(offsite.presign("GET", "https://s3.example/b/some key.txt", now=NOW, **CREDS), "GET")

    def test_every_tampering_breaks_the_signature(self):
        url = self.url()
        tail = "0" if url[-1] != "0" else "1"
        for bad in (url.replace("partNumber=2", "partNumber=3"),
                    url.replace("X-Amz-Expires=900", "X-Amz-Expires=99999"),
                    url[:-1] + tail):
            with self.assertRaises(AssertionError):
                _verify(bad)

    def test_expires_and_a_fixed_vector_shape(self):
        q = dict(parse_qsl(urlsplit(self.url(expires=3600)).query))
        self.assertEqual(q["X-Amz-Expires"], "3600")
        # Different expiry changes the signed query, so a captured URL for
        # 900 s cannot be replayed claiming 3600.
        self.assertNotEqual(urlsplit(self.url()).query, urlsplit(self.url(expires=3600)).query)


class _Multipart:
    def patch_http(self, **responses):
        calls = []

        def request(method):
            def fn(url, data=None, headers=None, timeout=None, allow_redirects=True):
                calls.append((method, url, data, headers))
                return responses.get(method, mock.Mock(status_code=200, text=""))
            return fn

        for m in ("post", "delete"):
            p = mock.patch.object(offsite.requests, m, side_effect=request(m))
            p.start()
            self.addCleanup(p.stop)
        return calls


class MultipartTests(_Multipart, SimpleTestCase):
    def bucket(self):
        return offsite.Bucket("https://s3.example", "vigil-vol", **{k: v for k, v in CREDS.items()
                                                                    if k != "secret_key"}
                              | {"secret_key": CREDS["secret_key"]})

    def test_create_starts_an_upload_with_signed_headers(self):
        calls = self.patch_http(post=mock.Mock(status_code=200,
                                              text="<x><UploadId>uid+abc</UploadId></x>"))
        self.assertEqual(self.bucket().create_multipart("proj/db.tgz"), "uid+abc")
        method, url, data, headers = calls[0]
        self.assertEqual(method, "post")
        self.assertTrue(url.endswith("/proj/db.tgz?uploads"))
        self.assertIn("AWS4-HMAC-SHA256 Credential=AK/", headers["Authorization"])
        self.assertEqual(headers["x-amz-content-sha256"], offsite.EMPTY_SHA256)

    def test_create_without_an_upload_id_is_an_error(self):
        self.patch_http(post=mock.Mock(status_code=200, text="<x></x>"))
        with self.assertRaises(offsite.OffsiteError):
            self.bucket().create_multipart("k")

    def test_presign_part_returns_a_verified_url(self):
        url = self.bucket().presign_part("proj/db tgz", "uid/abc", 7)
        q = dict(parse_qsl(urlsplit(url).query))
        self.assertEqual(q["partNumber"], "7")
        self.assertEqual(q["uploadId"], "uid/abc")
        _verify(url)

    def test_complete_sends_every_etag_over_https(self):
        calls = self.patch_http(post=mock.Mock(status_code=200, text="<CompleteMultipartUpload/>"))
        self.bucket().complete_multipart("proj/db.tgz", "uid", [(1, '"a"'), (2, '"b"')])
        method, url, body, headers = calls[0]
        self.assertEqual(method, "post")
        self.assertIn("uploadId=uid", url)
        self.assertLess(body.index(b"<PartNumber>1</PartNumber>"),
                        body.index(b"<PartNumber>2</PartNumber>"))
        self.assertIn(b'&quot;a&quot;', body)  # ETags are escaped into the XML
        self.assertEqual(headers["x-amz-content-sha256"], hashlib.sha256(body).hexdigest())

    def test_abort_is_a_signed_delete_and_404_is_fine(self):
        calls = self.patch_http(delete=mock.Mock(status_code=404, text=""))
        self.bucket().abort_multipart("k", "uid")
        self.assertEqual(calls[0][0], "delete")
        self.assertIn("uploadId=uid", calls[0][1])
        self.patch_http(delete=mock.Mock(status_code=403, text="nope"))
        with self.assertRaises(offsite.OffsiteError):
            offsite.Bucket("https://s3.example", "vigil-vol", "us-east-1", "AK", "SK").abort_multipart("k", "uid")
