#!/usr/bin/env python3
"""S3 Object Lock / MinIO WORM immutable snapshot provider for CITADEL Locksmith."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import threading
from urllib.parse import urlparse
import xml.etree.ElementTree as ET

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


@dataclass
class WormConfig:
    bucket: str
    endpoint_url: str | None = None
    region: str = "us-east-1"
    mode: str = "GOVERNANCE"
    retain_days: int = 30
    access_key: str | None = None
    secret_key: str | None = None

    @classmethod
    def from_env(cls) -> "WormConfig":
        bucket = os.environ.get("CITADEL_S3_BUCKET", "").strip()
        if not bucket:
            raise ValueError("CITADEL_S3_BUCKET is required for live S3 Object Lock mode")
        mode = os.environ.get("CITADEL_WORM_MODE", "GOVERNANCE").upper()
        if mode not in ("GOVERNANCE", "COMPLIANCE"):
            raise ValueError(f"Unsupported CITADEL_WORM_MODE: {mode!r}")
        return cls(
            bucket=bucket,
            endpoint_url=os.environ.get("CITADEL_S3_ENDPOINT") or None,
            region=os.environ.get("AWS_REGION", "us-east-1"),
            mode=mode,
            retain_days=int(os.environ.get("CITADEL_WORM_RETAIN_DAYS", "30")),
            access_key=os.environ.get("AWS_ACCESS_KEY_ID"),
            secret_key=os.environ.get("AWS_SECRET_ACCESS_KEY"),
        )


def make_s3_client(cfg: WormConfig):
    kwargs: dict = {
        "region_name": cfg.region,
        "config": Config(s3={"addressing_style": "path"}, signature_version="s3v4"),
    }
    if cfg.endpoint_url:
        kwargs["endpoint_url"] = cfg.endpoint_url
    if cfg.access_key and cfg.secret_key:
        kwargs["aws_access_key_id"] = cfg.access_key
        kwargs["aws_secret_access_key"] = cfg.secret_key
    return boto3.client("s3", **kwargs)


class S3WormVault:
    """Stores and restores SHA-256 verified snapshots in an S3 Object Lock bucket."""

    def __init__(self, client, bucket: str, mode: str = "GOVERNANCE", retain_days: int = 30):
        if mode not in ("GOVERNANCE", "COMPLIANCE"):
            raise ValueError(f"Invalid Object Lock mode: {mode!r}")
        self.client = client
        self.bucket = bucket
        self.mode = mode
        self.retain_days = retain_days

    def verify_object_lock_enabled(self) -> None:
        resp = self.client.get_object_lock_configuration(Bucket=self.bucket)
        enabled = resp.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled")
        if enabled != "Enabled":
            raise RuntimeError(f"Bucket {self.bucket!r} does not have ObjectLockEnabled=Enabled")

    def upload_snapshot(self, estate_dir: Path, prefix: str) -> dict[str, str]:
        self.verify_object_lock_enabled()
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        manifest: dict[str, str] = {}
        clean_prefix = prefix.strip("/")
        for p in sorted(estate_dir.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(estate_dir).as_posix()
            raw = p.read_bytes()
            sha_hex = hashlib.sha256(raw).hexdigest()
            sha_b64 = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
            manifest[rel] = sha_hex
            self.client.put_object(
                Bucket=self.bucket,
                Key=f"{clean_prefix}/{rel}",
                Body=raw,
                ChecksumSHA256=sha_b64,
                ObjectLockMode=self.mode,
                ObjectLockRetainUntilDate=retain_until,
            )
        manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
        manifest_b64 = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode("ascii")
        self.client.put_object(
            Bucket=self.bucket,
            Key=f"{clean_prefix}/_manifest.sha256.json",
            Body=manifest_bytes,
            ChecksumSHA256=manifest_b64,
            ObjectLockMode=self.mode,
            ObjectLockRetainUntilDate=retain_until,
        )
        return manifest

    def attempt_locked_delete(self, key: str) -> bool:
        """Verify an attacker cannot delete an Object-Locked snapshot object. Returns True if blocked."""
        try:
            self.client.delete_object(Bucket=self.bucket, Key=key)
            return False
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            return code in ("AccessDenied", "ObjectLocked", "403")

    def restore_snapshot(self, prefix: str, target_dir: Path) -> tuple[int, int]:
        clean_prefix = prefix.strip("/")
        manifest_obj = self.client.get_object(Bucket=self.bucket, Key=f"{clean_prefix}/_manifest.sha256.json")
        manifest: dict[str, str] = json.loads(manifest_obj["Body"].read().decode("utf-8"))
        target_root = target_dir.resolve()
        target_root.mkdir(parents=True, exist_ok=True)
        for p in target_root.rglob("*"):
            if p.is_file():
                p.unlink()
        verified = 0
        for rel_name, expected_sha in manifest.items():
            dest = (target_root / rel_name).resolve()
            if dest == target_root or target_root not in dest.parents:
                raise ValueError(f"Unsafe manifest path rejected: {rel_name!r}")
            obj = self.client.get_object(Bucket=self.bucket, Key=f"{clean_prefix}/{rel_name}")
            data = obj["Body"].read()
            if hashlib.sha256(data).hexdigest() != expected_sha:
                raise RuntimeError(f"SHA-256 verification failed for {rel_name!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            verified += 1
        return verified, len(manifest)


class LocalS3WormServer:
    """In-process S3 Object Lock server for exercising real boto3 S3 WORM workflows offline."""

    def __init__(self, bucket: str = "citadel-worm-vault"):
        self.bucket = bucket
        self.objects: dict[str, dict] = {}
        self.lock = threading.Lock()
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                parsed = urlparse(self.path)
                parts = parsed.path.lstrip("/").split("/", 1)
                if parts[0] != parent.bucket:
                    self._xml_error(404, "NoSuchBucket", "Bucket not found")
                    return
                if "object-lock" in parsed.query:
                    body = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                        '<ObjectLockEnabled>Enabled</ObjectLockEnabled>'
                        '</ObjectLockConfiguration>'
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                key = parts[1] if len(parts) > 1 else ""
                with parent.lock:
                    item = parent.objects.get(key)
                if not item:
                    self._xml_error(404, "NoSuchKey", "Key not found")
                    return
                data = item["body"]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("ETag", f'"{item["etag"]}"')
                self.send_header("x-amz-object-lock-mode", item["mode"])
                self.send_header("x-amz-object-lock-retain-until-date", item["retain_until"])
                self.end_headers()
                self.wfile.write(data)

            def do_PUT(self):
                parsed = urlparse(self.path)
                parts = parsed.path.lstrip("/").split("/", 1)
                if parts[0] != parent.bucket or len(parts) < 2:
                    self._xml_error(404, "NoSuchBucket", "Invalid target")
                    return
                key = parts[1]
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                mode = self.headers.get("x-amz-object-lock-mode", "")
                retain_until = self.headers.get("x-amz-object-lock-retain-until-date", "")
                if mode not in ("GOVERNANCE", "COMPLIANCE") or not retain_until:
                    self._xml_error(400, "InvalidRequest", "Object Lock headers required")
                    return
                etag = hashlib.md5(body).hexdigest()
                with parent.lock:
                    parent.objects[key] = {
                        "body": body,
                        "etag": etag,
                        "mode": mode,
                        "retain_until": retain_until,
                    }
                self.send_response(200)
                self.send_header("ETag", f'"{etag}"')
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self):
                parsed = urlparse(self.path)
                parts = parsed.path.lstrip("/").split("/", 1)
                key = parts[1] if len(parts) > 1 else ""
                with parent.lock:
                    item = parent.objects.get(key)
                if item and item["mode"] in ("GOVERNANCE", "COMPLIANCE"):
                    self._xml_error(403, "AccessDenied", "Object Lock prevents deletion while retained")
                    return
                self.send_response(204)
                self.end_headers()

            def _xml_error(self, status: int, code: str, message: str):
                root = ET.Element("Error")
                ET.SubElement(root, "Code").text = code
                ET.SubElement(root, "Message").text = message
                payload = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                self.send_response(status)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.endpoint_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *args):
        self._server.shutdown()
        self._server.server_close()


def _run_self_test() -> int:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="citadel-worm-cli-") as tmp:
        base = Path(tmp)
        src = base / "src"
        (src / "nested").mkdir(parents=True)
        (src / "a.txt").write_text("alpha")
        (src / "nested" / "b.txt").write_text("beta")
        with LocalS3WormServer(bucket="citadel-self-test") as srv:
            cfg = WormConfig(
                bucket="citadel-self-test",
                endpoint_url=srv.endpoint_url,
                mode="GOVERNANCE",
                retain_days=7,
                access_key="test",
                secret_key="test-secret",
            )
            vault = S3WormVault(make_s3_client(cfg), cfg.bucket, mode=cfg.mode, retain_days=cfg.retain_days)
            manifest = vault.upload_snapshot(src, "snap-1")
            assert len(manifest) == 2
            assert vault.attempt_locked_delete("snap-1/a.txt")
            dst = base / "dst"
            verified, expected = vault.restore_snapshot("snap-1", dst)
            assert verified == expected == 2
            assert (dst / "nested" / "b.txt").read_text() == "beta"
    print("[PASS] worm_vault self-test verified Object Lock, delete rejection, and nested SHA-256 restore")
    return 0


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run offline S3 Object Lock verification")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("verify-bucket", help="Verify CITADEL_S3_BUCKET has Object Lock enabled")

    p_bak = sub.add_parser("backup", help="Upload a SHA-256 verified snapshot with Object Lock")
    p_bak.add_argument("--source", type=Path, required=True)
    p_bak.add_argument("--prefix", required=True)

    p_res = sub.add_parser("restore", help="Restore and SHA-256 verify a snapshot")
    p_res.add_argument("--prefix", required=True)
    p_res.add_argument("--dest", type=Path, required=True)

    args = parser.parse_args()
    if args.self_test:
        return _run_self_test()
    if not args.command:
        parser.print_help()
        return 2

    cfg = WormConfig.from_env()
    vault = S3WormVault(make_s3_client(cfg), cfg.bucket, mode=cfg.mode, retain_days=cfg.retain_days)
    if args.command == "verify-bucket":
        vault.verify_object_lock_enabled()
        print(f"OK: bucket {cfg.bucket!r} has ObjectLockEnabled=Enabled")
        return 0
    if args.command == "backup":
        manifest = vault.upload_snapshot(args.source, args.prefix)
        print(f"Backed up {len(manifest)} file(s) to s3://{cfg.bucket}/{args.prefix.strip('/')} ({cfg.mode}, {cfg.retain_days}d)")
        return 0
    if args.command == "restore":
        verified, expected = vault.restore_snapshot(args.prefix, args.dest)
        print(f"Restored and SHA-256 verified {verified}/{expected} file(s) into {args.dest}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
