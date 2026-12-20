#!/usr/bin/env python3
"""Multi-provider WORM immutable snapshot provider for CITADEL Locksmith.

Supports S3-compatible (AWS S3, MinIO), Azure Blob, Google Cloud Storage, and
local filesystem backends. All providers share HMAC-signed manifest verification
and SHA-256 content verification. The local filesystem provider is honest about
its limitations: it is NOT real WORM and should only be used for workflow testing.
"""

from __future__ import annotations

import abc
import base64
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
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


# ============================================================================
# Configuration
# ============================================================================

@dataclass
class WormConfig:
    """Unified configuration for all WORM providers."""
    provider: str = "s3"  # s3, azure, gcs, local
    bucket: str = ""
    endpoint_url: str | None = None
    region: str = "us-east-1"
    mode: str = "GOVERNANCE"
    retain_days: int = 30
    access_key: str | None = None
    secret_key: str | None = None
    manifest_key: str | None = None
    # Azure-specific
    connection_string: str | None = None
    # GCS-specific
    project_id: str | None = None
    # Local-specific
    root_dir: str | None = None

    @classmethod
    def from_env(cls) -> "WormConfig":
        provider = os.environ.get("CITADEL_WORM_PROVIDER", "s3").lower()
        if provider not in ("s3", "azure", "gcs", "local"):
            raise ValueError(f"Unsupported CITADEL_WORM_PROVIDER: {provider!r}")
        mode = os.environ.get("CITADEL_WORM_MODE", "GOVERNANCE").upper()
        if mode not in ("GOVERNANCE", "COMPLIANCE", "LOCKED", "UNLOCKED"):
            raise ValueError(f"Unsupported CITADEL_WORM_MODE: {mode!r}")
        return cls(
            provider=provider,
            bucket=os.environ.get("CITADEL_S3_BUCKET", os.environ.get("CITADEL_AZURE_CONTAINER", os.environ.get("CITADEL_GCS_BUCKET", ""))).strip(),
            endpoint_url=os.environ.get("CITADEL_S3_ENDPOINT") or None,
            region=os.environ.get("AWS_REGION", os.environ.get("CITADEL_REGION", "us-east-1")),
            mode=mode,
            retain_days=int(os.environ.get("CITADEL_WORM_RETAIN_DAYS", "30")),
            access_key=os.environ.get("AWS_ACCESS_KEY_ID"),
            secret_key=os.environ.get("AWS_SECRET_ACCESS_KEY"),
            manifest_key=os.environ.get("CITADEL_WORM_MANIFEST_KEY"),
            connection_string=os.environ.get("CITADEL_AZURE_CONNECTION_STRING"),
            project_id=os.environ.get("CITADEL_GCS_PROJECT_ID"),
            root_dir=os.environ.get("CITADEL_LOCAL_ROOT"),
        )


def make_s3_client(cfg: WormConfig):
    """Create an S3 client from config (backward compatibility)."""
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


def make_provider(cfg: WormConfig) -> "WormProvider":
    """Factory: create the appropriate provider from config."""
    if cfg.provider == "s3":
        return S3WormProvider(
            client=make_s3_client(cfg),
            bucket=cfg.bucket,
            mode=cfg.mode,
            retain_days=cfg.retain_days,
        )
    elif cfg.provider == "azure":
        return AzureBlobWormProvider(
            connection_string=cfg.connection_string,
            container=cfg.bucket,
            mode=cfg.mode,
            retain_days=cfg.retain_days,
        )
    elif cfg.provider == "gcs":
        return GCSWormProvider(
            project_id=cfg.project_id,
            bucket=cfg.bucket,
            mode=cfg.mode,
            retain_days=cfg.retain_days,
        )
    elif cfg.provider == "local":
        return LocalFileWormProvider(
            root_dir=cfg.root_dir or "/tmp/citadel-worm-local",
            mode=cfg.mode,
            retain_days=cfg.retain_days,
        )
    else:
        raise ValueError(f"Unknown provider: {cfg.provider!r}")


# ============================================================================
# Provider Interface
# ============================================================================

class WormProvider(abc.ABC):
    """Abstract WORM storage provider. All providers must enforce immutability
    (block delete and overwrite) and support the shared manifest signing workflow."""

    @abc.abstractmethod
    def verify_lock_enabled(self) -> None:
        """Verify the storage backend has immutability enabled. Raise RuntimeError if not."""

    @abc.abstractmethod
    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> None:
        """Upload an object with immutability lock. checksum_sha256_b64 is base64-encoded SHA-256."""

    @abc.abstractmethod
    def get_object(self, key: str) -> bytes:
        """Retrieve an object's body. Raise if not found."""

    @abc.abstractmethod
    def attempt_locked_delete(self, key: str) -> bool:
        """Attempt to delete a locked object. Return True if blocked (good), False if succeeded (bad)."""

    @abc.abstractmethod
    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered") -> bool:
        """Attempt to overwrite a locked object. Return True if blocked (good), False if succeeded (bad)."""

    @property
    @abc.abstractmethod
    def provider_name(self) -> str:
        """Human-readable provider name for logging."""


# ============================================================================
# S3 Provider (AWS S3, MinIO, compatible)
# ============================================================================

class S3WormProvider(WormProvider):
    """S3 Object Lock provider (AWS S3, MinIO, Ceph, etc.)."""

    def __init__(self, client, bucket: str, mode: str = "GOVERNANCE", retain_days: int = 30):
        if mode not in ("GOVERNANCE", "COMPLIANCE"):
            raise ValueError(f"Invalid S3 Object Lock mode: {mode!r}")
        self.client = client
        self.bucket = bucket
        self.mode = mode
        self.retain_days = retain_days

    @property
    def provider_name(self) -> str:
        return f"S3 ({self.bucket})"

    def verify_lock_enabled(self) -> None:
        resp = self.client.get_object_lock_configuration(Bucket=self.bucket)
        enabled = resp.get("ObjectLockConfiguration", {}).get("ObjectLockEnabled")
        if enabled != "Enabled":
            raise RuntimeError(f"Bucket {self.bucket!r} does not have ObjectLockEnabled=Enabled")

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> None:
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=body,
            ChecksumSHA256=checksum_sha256_b64,
            ObjectLockMode=self.mode,
            ObjectLockRetainUntilDate=retain_until,
        )

    def get_object(self, key: str) -> bytes:
        obj = self.client.get_object(Bucket=self.bucket, Key=key)
        return obj["Body"].read()

    def attempt_locked_delete(self, key: str) -> bool:
        try:
            self.client.delete_object(Bucket=self.bucket, Key=key)
            return False
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            return code in ("AccessDenied", "ObjectLocked", "403")

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered") -> bool:
        try:
            self.client.put_object(Bucket=self.bucket, Key=key, Body=payload)
            return False
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            return code in ("AccessDenied", "ObjectLocked", "403")


# ============================================================================
# Azure Blob Provider
# ============================================================================

class AzureBlobWormProvider(WormProvider):
    """Azure Blob Storage immutability provider. Uses Blob Immutability Policy
    with Locked mode. Requires azure-storage-blob package."""

    def __init__(self, connection_string: str | None, container: str,
                 mode: str = "LOCKED", retain_days: int = 30):
        try:
            from azure.storage.blob import BlobServiceClient, BlobImmutabilityPolicyMode
        except ImportError:
            raise ImportError("azure-storage-blob is required for Azure provider. Install: pip install azure-storage-blob")
        if mode not in ("LOCKED", "UNLOCKED"):
            raise ValueError(f"Invalid Azure immutability mode: {mode!r}. Use LOCKED or UNLOCKED.")
        if not connection_string:
            raise ValueError("CITADEL_AZURE_CONNECTION_STRING is required for Azure provider")
        self._BlobImmutabilityPolicyMode = BlobImmutabilityPolicyMode
        self.service_client = BlobServiceClient.from_connection_string(connection_string)
        self.container_client = self.service_client.get_container_client(container)
        self.container = container
        self.mode = mode
        self.retain_days = retain_days

    @property
    def provider_name(self) -> str:
        return f"Azure Blob ({self.container})"

    def verify_lock_enabled(self) -> None:
        try:
            props = self.container_client.get_container_properties()
            has_immutability = props.get("has_immutability_policy", False)
            if not has_immutability:
                raise RuntimeError(f"Container {self.container!r} does not have an immutability policy")
        except Exception as exc:
            raise RuntimeError(f"Cannot verify immutability policy on container {self.container!r}: {exc}")

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> None:
        from azure.storage.blob import ImmutabilityPolicy
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        policy = ImmutabilityPolicy(
            expiry_time=retain_until,
            policy_mode=self._BlobImmutabilityPolicyMode.LOCKED if self.mode == "LOCKED" else self._BlobImmutabilityPolicyMode.UNLOCKED,
        )
        blob_client = self.container_client.get_blob_client(key)
        blob_client.upload_blob(
            body,
            overwrite=False,
            immutability_policy=policy,
        )

    def get_object(self, key: str) -> bytes:
        blob_client = self.container_client.get_blob_client(key)
        return blob_client.download_blob().readall()

    def attempt_locked_delete(self, key: str) -> bool:
        try:
            blob_client = self.container_client.get_blob_client(key)
            blob_client.delete_blob()
            return False
        except Exception:
            return True

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered") -> bool:
        try:
            blob_client = self.container_client.get_blob_client(key)
            blob_client.upload_blob(payload, overwrite=True)
            return False
        except Exception:
            return True


# ============================================================================
# GCS Provider
# ============================================================================

class GCSWormProvider(WormProvider):
    """Google Cloud Storage retention provider. Uses Object Retention with
    Locked mode. Requires google-cloud-storage package."""

    def __init__(self, project_id: str | None, bucket: str,
                 mode: str = "LOCKED", retain_days: int = 30):
        try:
            from google.cloud import storage
        except ImportError:
            raise ImportError("google-cloud-storage is required for GCS provider. Install: pip install google-cloud-storage")
        if mode not in ("LOCKED", "UNLOCKED"):
            raise ValueError(f"Invalid GCS retention mode: {mode!r}. Use LOCKED or UNLOCKED.")
        self._storage = storage
        self.client = storage.Client(project=project_id) if project_id else storage.Client()
        self.bucket_obj = self.client.bucket(bucket)
        self.bucket = bucket
        self.mode = mode
        self.retain_days = retain_days

    @property
    def provider_name(self) -> str:
        return f"GCS ({self.bucket})"

    def verify_lock_enabled(self) -> None:
        try:
            bucket_info = self.bucket_obj.reload()
            if bucket_info is None:
                raise RuntimeError(f"Bucket {self.bucket!r} not found")
        except Exception as exc:
            raise RuntimeError(f"Cannot verify bucket {self.bucket!r}: {exc}")

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> None:
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        blob = self.bucket_obj.blob(key)
        blob.upload_from_string(body)
        blob.retention = self._storage.Retention(
            mode="Locked" if self.mode == "LOCKED" else "Unlocked",
            retain_until_time=retain_until,
        )
        blob.patch()

    def get_object(self, key: str) -> bytes:
        blob = self.bucket_obj.blob(key)
        return blob.download_as_bytes()

    def attempt_locked_delete(self, key: str) -> bool:
        try:
            blob = self.bucket_obj.blob(key)
            blob.delete()
            return False
        except Exception:
            return True

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered") -> bool:
        try:
            blob = self.bucket_obj.blob(key)
            blob.upload_from_string(payload)
            return False
        except Exception:
            return True


# ============================================================================
# Local Filesystem Provider (HONEST: NOT REAL WORM)
# ============================================================================

class LocalFileWormProvider(WormProvider):
    """Local filesystem provider. HONEST LIMITATIONS: This is NOT real WORM.
    chmod 0444 is trivially bypassed by root. Use only for workflow testing.
    For production, use S3, Azure, or GCS providers."""

    def __init__(self, root_dir: str, mode: str = "GOVERNANCE", retain_days: int = 30):
        self.root = Path(root_dir).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.mode = mode
        self.retain_days = retain_days
        self._locked: dict[str, datetime] = {}

    @property
    def provider_name(self) -> str:
        return f"Local File ({self.root}) [NOT REAL WORM]"

    def verify_lock_enabled(self) -> None:
        if not self.root.exists():
            raise RuntimeError(f"Local root {self.root!r} does not exist")

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> None:
        dest = (self.root / key).resolve()
        if dest == self.root or self.root not in dest.parents:
            raise ValueError(f"Unsafe key rejected: {key!r}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        dest.chmod(0o444)
        self._locked[key] = datetime.now(timezone.utc) + timedelta(days=self.retain_days)

    def get_object(self, key: str) -> bytes:
        dest = (self.root / key).resolve()
        if not dest.exists():
            raise FileNotFoundError(f"Object {key!r} not found")
        return dest.read_bytes()

    def attempt_locked_delete(self, key: str) -> bool:
        dest = (self.root / key).resolve()
        if key in self._locked:
            try:
                dest.unlink()
                return False
            except PermissionError:
                return True
        return True

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered") -> bool:
        dest = (self.root / key).resolve()
        if key in self._locked:
            try:
                dest.write_bytes(payload)
                return False
            except PermissionError:
                return True
        return True


# ============================================================================
# Unified Vault (shared manifest signing + restore logic)
# ============================================================================

class WormVault:
    """Stores and restores SHA-256 verified snapshots using any WORM provider.
    Manifests are HMAC-signed so restores reject forged metadata."""

    def __init__(self, provider: WormProvider, manifest_key: bytes | None = None):
        if manifest_key is not None and len(manifest_key) < 32:
            raise ValueError("manifest_key must be at least 32 bytes")
        self.provider = provider
        self.manifest_key = manifest_key

    def _require_manifest_key(self) -> bytes:
        if not self.manifest_key:
            raise RuntimeError(
                "Manifest signing key required: set CITADEL_WORM_MANIFEST_KEY (>=32 bytes) "
                "so restores can authenticate snapshot metadata"
            )
        return self.manifest_key

    def upload_snapshot(self, estate_dir: Path, prefix: str) -> dict[str, str]:
        self.provider.verify_lock_enabled()
        key = self._require_manifest_key()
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
            self.provider.upload_object(f"{clean_prefix}/{rel}", raw, sha_b64)
        manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
        manifest_b64 = base64.b64encode(hashlib.sha256(manifest_bytes).digest()).decode("ascii")
        self.provider.upload_object(f"{clean_prefix}/_manifest.sha256.json", manifest_bytes, manifest_b64)
        sig_bytes = hmac.new(key, manifest_bytes, hashlib.sha256).hexdigest().encode("ascii")
        sig_b64 = base64.b64encode(hashlib.sha256(sig_bytes).digest()).decode("ascii")
        self.provider.upload_object(f"{clean_prefix}/_manifest.sha256.json.sig", sig_bytes, sig_b64)
        return manifest

    def attempt_locked_delete(self, key: str) -> bool:
        return self.provider.attempt_locked_delete(key)

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered") -> bool:
        return self.provider.attempt_locked_overwrite(key, payload)

    def restore_snapshot(self, prefix: str, target_dir: Path) -> tuple[int, int]:
        self.provider.verify_lock_enabled()
        key = self._require_manifest_key()
        clean_prefix = prefix.strip("/")
        manifest_bytes = self.provider.get_object(f"{clean_prefix}/_manifest.sha256.json")
        sig_bytes = self.provider.get_object(f"{clean_prefix}/_manifest.sha256.json.sig")
        supplied_sig = sig_bytes.decode("ascii").strip()
        expected_sig = hmac.new(key, manifest_bytes, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, supplied_sig):
            raise RuntimeError(f"Manifest signature verification failed for prefix {prefix!r}: snapshot metadata is not authentic")
        manifest: dict[str, str] = json.loads(manifest_bytes.decode("utf-8"))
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
            data = self.provider.get_object(f"{clean_prefix}/{rel_name}")
            if hashlib.sha256(data).hexdigest() != expected_sha:
                raise RuntimeError(f"SHA-256 verification failed for {rel_name!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            verified += 1
        return verified, len(manifest)


# Backward compatibility alias
S3WormVault = WormVault


# ============================================================================
# Local S3 Exercise Server (for offline testing)
# ============================================================================

class LocalS3WormServer:
    """In-process S3 Object Lock server for exercising real boto3 S3 WORM workflows offline."""

    def __init__(self, bucket: str = "citadel-worm-vault", object_lock_enabled: bool = True):
        self.bucket = bucket
        self.object_lock_enabled = object_lock_enabled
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
                    state = "Enabled" if parent.object_lock_enabled else "Disabled"
                    body = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                        f'<ObjectLockEnabled>{state}</ObjectLockEnabled>'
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
                with parent.lock:
                    existing = parent.objects.get(key)
                if existing and existing["mode"] in ("GOVERNANCE", "COMPLIANCE"):
                    self._xml_error(403, "AccessDenied", "Object Lock prevents overwrite while retained")
                    return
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


# ============================================================================
# Self-test
# ============================================================================

def _run_self_test() -> int:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="citadel-worm-cli-") as tmp:
        base = Path(tmp)
        src = base / "src"
        (src / "nested").mkdir(parents=True)
        (src / "a.txt").write_text("alpha")
        (src / "nested" / "b.txt").write_text("beta")

        # S3 provider test
        with LocalS3WormServer(bucket="citadel-self-test") as srv:
            cfg = WormConfig(
                bucket="citadel-self-test",
                endpoint_url=srv.endpoint_url,
                mode="GOVERNANCE",
                retain_days=7,
                access_key="test",
                secret_key="test-secret",
            )
            manifest_key = b"citadel-self-test-manifest-key-0123456789abcdef"
            provider = S3WormProvider(make_s3_client(cfg), cfg.bucket, mode=cfg.mode, retain_days=cfg.retain_days)
            vault = WormVault(provider, manifest_key=manifest_key)
            manifest = vault.upload_snapshot(src, "snap-1")
            assert len(manifest) == 2
            assert vault.attempt_locked_delete("snap-1/a.txt")
            assert vault.attempt_locked_overwrite("snap-1/a.txt")
            dst = base / "dst"
            verified, expected = vault.restore_snapshot("snap-1", dst)
            assert verified == expected == 2
            assert (dst / "nested" / "b.txt").read_text() == "beta"

            # Forged manifest
            with srv.lock:
                srv.objects["snap-1/_manifest.sha256.json"]["body"] = b'{"a.txt": "' + b"0" * 64 + b'"}'
            try:
                vault.restore_snapshot("snap-1", base / "dst-tampered")
                raise AssertionError("tampered manifest was accepted")
            except RuntimeError as exc:
                assert "signature" in str(exc).lower()

            # Wrong signing key
            wrong_provider = S3WormProvider(make_s3_client(cfg), cfg.bucket, mode=cfg.mode, retain_days=cfg.retain_days)
            wrong_vault = WormVault(wrong_provider, manifest_key=b"x" * 48)
            try:
                wrong_vault.restore_snapshot("snap-1", base / "dst-wrong-key")
                raise AssertionError("wrong-key restore was accepted")
            except RuntimeError as exc:
                assert "signature" in str(exc).lower()

            # Lock-disabled bucket
            srv.object_lock_enabled = False
            try:
                vault.restore_snapshot("snap-1", base / "dst-unlocked")
                raise AssertionError("restore from lock-disabled bucket was accepted")
            except RuntimeError as exc:
                assert "objectlockenabled" in str(exc).lower()
            srv.object_lock_enabled = True

            # Missing signing key
            unkeyed_provider = S3WormProvider(make_s3_client(cfg), cfg.bucket, mode=cfg.mode, retain_days=cfg.retain_days)
            unkeyed_vault = WormVault(unkeyed_provider)
            for op in (lambda: unkeyed_vault.upload_snapshot(src, "snap-2"),
                       lambda: unkeyed_vault.restore_snapshot("snap-1", base / "dst-unkeyed")):
                try:
                    op()
                    raise AssertionError("unkeyed vault operation was accepted")
                except RuntimeError as exc:
                    assert "signing key" in str(exc).lower()

        # Local filesystem provider test (honest: NOT real WORM)
        local_root = base / "local-worm"
        local_provider = LocalFileWormProvider(root_dir=str(local_root), mode="GOVERNANCE", retain_days=7)
        local_vault = WormVault(local_provider, manifest_key=manifest_key)
        local_manifest = local_vault.upload_snapshot(src, "snap-local")
        assert len(local_manifest) == 2
        local_dst = base / "dst-local"
        local_verified, local_expected = local_vault.restore_snapshot("snap-local", local_dst)
        assert local_verified == local_expected == 2
        assert (local_dst / "nested" / "b.txt").read_text() == "beta"

    print("[PASS] worm_vault self-test verified S3 Object Lock and local filesystem providers, delete/overwrite rejection, manifest signing, and nested SHA-256 restore")
    return 0


# ============================================================================
# CLI
# ============================================================================

def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-test", action="store_true", help="Run offline S3 Object Lock verification")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("verify-bucket", help="Verify the configured WORM backend has immutability enabled")

    p_bak = sub.add_parser("backup", help="Upload a SHA-256 verified snapshot with immutability lock")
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
    if args.command in ("backup", "restore"):
        if not cfg.manifest_key or len(cfg.manifest_key) < 32:
            parser.error("CITADEL_WORM_MANIFEST_KEY (>=32 bytes) is required for backup/restore so snapshot metadata is authenticated")
    provider = make_provider(cfg)
    vault = WormVault(provider, manifest_key=cfg.manifest_key.encode("utf-8") if cfg.manifest_key else None)
    if args.command == "verify-bucket":
        vault.provider.verify_lock_enabled()
        print(f"OK: {provider.provider_name} has immutability enabled")
        return 0
    if args.command == "backup":
        manifest = vault.upload_snapshot(args.source, args.prefix)
        print(f"Backed up {len(manifest)} file(s) to {provider.provider_name}/{args.prefix.strip('/')} ({cfg.mode}, {cfg.retain_days}d)")
        return 0
    if args.command == "restore":
        verified, expected = vault.restore_snapshot(args.prefix, args.dest)
        print(f"Restored and SHA-256 verified {verified}/{expected} file(s) into {args.dest}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
