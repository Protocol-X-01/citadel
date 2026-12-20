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
import itertools
import json
import os
from pathlib import Path
import threading
import uuid
from urllib.parse import parse_qs, urlparse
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
    (block delete and overwrite) and support the shared manifest signing workflow.

    Versioned backends (S3 Object Lock, GCS Object Retention, Azure blob versioning)
    return a version id from upload_object. The vault records these ids in the
    signed manifest and restores by pinned version, so an attacker who can add new
    (unretained) versions cannot shadow the authentic snapshot data."""

    @abc.abstractmethod
    def verify_lock_enabled(self) -> None:
        """Verify the storage backend has immutability enabled. Raise RuntimeError if not."""

    @abc.abstractmethod
    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> str | None:
        """Upload an object with immutability lock. checksum_sha256_b64 is base64-encoded SHA-256.
        Returns the backend version id (for versioned backends) or None."""

    @abc.abstractmethod
    def get_object(self, key: str, version_id: str | None = None) -> bytes:
        """Retrieve an object's body, optionally a pinned version. Raise if not found."""

    def list_versions(self, key: str) -> list[str]:
        """Version ids for key, newest first. Empty list if the backend is not versioned."""
        return []

    def verify_version_retained(self, key: str, version_id: str) -> None:
        """Raise RuntimeError if the pinned version has lost its retention lock."""
        return None

    @abc.abstractmethod
    def attempt_locked_delete(self, key: str, version_id: str | None = None) -> bool:
        """Attempt to delete a locked object (pinned version when given).
        Return True if blocked (good), False if the protected data was destroyed (bad)."""

    @abc.abstractmethod
    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered", version_id: str | None = None) -> bool:
        """Attempt to overwrite a locked object. On versioned backends a successful PUT
        only shadows the pinned version, so with version_id this probe verifies the
        pinned bytes survive unchanged. Return True if the locked data is intact."""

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

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> str | None:
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        resp = self.client.put_object(
            Bucket=self.bucket,
            Key=key,
            Body=body,
            ChecksumSHA256=checksum_sha256_b64,
            ObjectLockMode=self.mode,
            ObjectLockRetainUntilDate=retain_until,
        )
        vid = resp.get("VersionId")
        return vid if vid and vid != "null" else None

    def get_object(self, key: str, version_id: str | None = None) -> bytes:
        kwargs: dict = {"Bucket": self.bucket, "Key": key}
        if version_id:
            kwargs["VersionId"] = version_id
        obj = self.client.get_object(**kwargs)
        return obj["Body"].read()

    def list_versions(self, key: str) -> list[str]:
        found: list[tuple] = []
        kwargs: dict = {"Bucket": self.bucket, "Prefix": key}
        while True:
            resp = self.client.list_object_versions(**kwargs)
            for v in resp.get("Versions", []):
                if v.get("Key") == key and v.get("VersionId"):
                    found.append((v.get("LastModified"), v["VersionId"]))
            if not resp.get("IsTruncated"):
                break
            kwargs["KeyMarker"] = resp.get("NextKeyMarker", "")
            kwargs["VersionIdMarker"] = resp.get("NextVersionIdMarker", "")
        found.sort(key=lambda item: item[0] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        return [vid for _, vid in found]

    def verify_version_retained(self, key: str, version_id: str) -> None:
        try:
            resp = self.client.get_object_retention(Bucket=self.bucket, Key=key, VersionId=version_id)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            raise RuntimeError(
                f"Object Lock retention is gone from {key!r} version {version_id} ({code}): "
                f"a governance bypass or lock removal happened; refusing to trust this snapshot"
            )
        mode = resp.get("Retention", {}).get("Mode")
        if mode not in ("GOVERNANCE", "COMPLIANCE"):
            raise RuntimeError(f"Pinned version of {key!r} has no WORM retention mode (got {mode!r})")

    def attempt_locked_delete(self, key: str, version_id: str | None = None) -> bool:
        try:
            kwargs: dict = {"Bucket": self.bucket, "Key": key}
            if version_id:
                kwargs["VersionId"] = version_id
            self.client.delete_object(**kwargs)
            # Without a pinned version this only proves a delete marker or shadow could be
            # created; the retained data itself was never at risk. With the pinned version
            # a success means protected data was destroyed.
            return False
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            return code in ("AccessDenied", "ObjectLocked", "403")

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered", version_id: str | None = None) -> bool:
        original = self.get_object(key, version_id) if version_id else None
        try:
            resp = self.client.put_object(Bucket=self.bucket, Key=key, Body=payload)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            return code in ("AccessDenied", "ObjectLocked", "403")
        if version_id is None:
            return False
        # The PUT succeeded as a new (shadow) version. The locked version is what matters:
        # verify its bytes are unchanged, then clean up our own shadow if it is unretained.
        intact = self.get_object(key, version_id) == original
        shadow_id = resp.get("VersionId")
        if shadow_id and shadow_id != "null":
            try:
                self.client.delete_object(Bucket=self.bucket, Key=key, VersionId=shadow_id)
            except ClientError:
                pass
        return intact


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

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> str | None:
        from azure.storage.blob import ImmutabilityPolicy
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        policy = ImmutabilityPolicy(
            expiry_time=retain_until,
            policy_mode=self._BlobImmutabilityPolicyMode.LOCKED if self.mode == "LOCKED" else self._BlobImmutabilityPolicyMode.UNLOCKED,
        )
        blob_client = self.container_client.get_blob_client(key)
        try:
            resp = blob_client.upload_blob(
                body,
                overwrite=False,
                immutability_policy=policy,
            )
        except Exception as exc:
            code = getattr(exc, "error_code", None) or ""
            if code == "ImmutableStorageWithVersioningIsNotEnabled":
                raise RuntimeError(
                    f"Container {self.container!r} does not support version-level immutability. "
                    "Create the container with immutableStorageWithVersioning enabled "
                    "(portal: 'Enable version-level immutability support'; ARM: properties.immutableStorageWithVersioning.enabled=true), "
                    "or migrate an existing container with the object-level WORM migration "
                    "(az storage container set-permission is not enough; use the begin_object_level_worm ARM operation)."
                ) from exc
            raise
        if isinstance(resp, dict):
            return resp.get("version_id") or None
        return getattr(resp, "version_id", None)

    def get_object(self, key: str, version_id: str | None = None) -> bytes:
        blob_client = self.container_client.get_blob_client(key)
        kwargs = {"version_id": version_id} if version_id else {}
        return blob_client.download_blob(**kwargs).readall()

    def list_versions(self, key: str) -> list[str]:
        found = []
        for blob in self.container_client.list_blobs(name_starts_with=key, include=["versions"]):
            if blob.name == key and getattr(blob, "version_id", None):
                found.append((getattr(blob, "creation_time", None) or datetime.min.replace(tzinfo=timezone.utc), blob.version_id))
        found.sort(key=lambda item: item[0], reverse=True)
        return [vid for _, vid in found]

    def verify_version_retained(self, key: str, version_id: str) -> None:
        blob_client = self.container_client.get_blob_client(key)
        props = blob_client.get_blob_properties(version_id=version_id)
        policy = getattr(props, "immutability_policy", None)
        if isinstance(policy, dict):
            mode = policy.get("policy_mode") or policy.get("mode")
        else:
            mode = getattr(policy, "mode", None) or getattr(policy, "policy_mode", None)
        if policy is None or mode is None:
            raise RuntimeError(f"Pinned version of {key!r} has lost its immutability policy")

    def attempt_locked_delete(self, key: str, version_id: str | None = None) -> bool:
        try:
            blob_client = self.container_client.get_blob_client(key)
            kwargs = {"version_id": version_id} if version_id else {}
            blob_client.delete_blob(**kwargs)
            return False
        except Exception:
            return True

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered", version_id: str | None = None) -> bool:
        blob_client = self.container_client.get_blob_client(key)
        original = self.get_object(key, version_id) if version_id else None
        try:
            resp = blob_client.upload_blob(payload, overwrite=True)
        except Exception:
            return True
        if version_id is None:
            return False
        intact = self.get_object(key, version_id) == original
        shadow_id = resp.get("version_id") if isinstance(resp, dict) else getattr(resp, "version_id", None)
        if shadow_id:
            try:
                blob_client.delete_blob(version_id=shadow_id)
            except Exception:
                pass
        return intact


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
        mode = getattr(self.bucket_obj, "object_retention_mode", None)
        if mode != "Enabled":
            raise RuntimeError(
                f"Bucket {self.bucket!r} does not support per-object retention "
                f"(objectRetention mode={mode!r}). Object retention can only be "
                "enabled at bucket creation time: create the bucket with object "
                "retention enabled (gcloud storage buckets create "
                "--object-retention=enabled, or JSON objectRetention.mode="
                "\"Enabled\") and enable object versioning for pinned restores.")

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> str | None:
        retain_until = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        blob = self.bucket_obj.blob(key)
        blob.upload_from_string(body)
        retention = blob.retention
        retention.mode = "Locked" if self.mode == "LOCKED" else "Unlocked"
        retention.retain_until_time = retain_until
        blob.patch()
        return str(blob.generation) if getattr(blob, "generation", None) else None

    def get_object(self, key: str, version_id: str | None = None) -> bytes:
        blob = self.bucket_obj.blob(key, generation=int(version_id)) if version_id else self.bucket_obj.blob(key)
        return blob.download_as_bytes()

    def list_versions(self, key: str) -> list[str]:
        found = []
        for blob in self.bucket_obj.list_blobs(prefix=key, versions=True):
            if blob.name == key and getattr(blob, "generation", None):
                found.append((getattr(blob, "time_created", None) or datetime.min.replace(tzinfo=timezone.utc), str(blob.generation)))
        found.sort(key=lambda item: item[0], reverse=True)
        return [gen for _, gen in found]

    def verify_version_retained(self, key: str, version_id: str) -> None:
        blob = self.bucket_obj.blob(key, generation=int(version_id))
        blob.reload()
        retention = getattr(blob, "retention", None)
        if retention is None or getattr(retention, "mode", None) not in ("Locked", "Unlocked"):
            raise RuntimeError(f"Pinned generation of {key!r} has lost its retention lock")

    def attempt_locked_delete(self, key: str, version_id: str | None = None) -> bool:
        try:
            blob = self.bucket_obj.blob(key, generation=int(version_id)) if version_id else self.bucket_obj.blob(key)
            blob.delete()
            return False
        except Exception:
            return True

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered", version_id: str | None = None) -> bool:
        original = self.get_object(key, version_id) if version_id else None
        try:
            blob = self.bucket_obj.blob(key)
            blob.upload_from_string(payload)
        except Exception:
            return True
        if version_id is None:
            return False
        intact = self.get_object(key, version_id) == original
        shadow_gen = getattr(blob, "generation", None)
        if shadow_gen:
            try:
                self.bucket_obj.blob(key, generation=int(shadow_gen)).delete()
            except Exception:
                pass
        return intact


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

    def upload_object(self, key: str, body: bytes, checksum_sha256_b64: str) -> str | None:
        dest = (self.root / key).resolve()
        if dest == self.root or self.root not in dest.parents:
            raise ValueError(f"Unsafe key rejected: {key!r}")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(body)
        dest.chmod(0o444)
        self._locked[key] = datetime.now(timezone.utc) + timedelta(days=self.retain_days)
        return None

    def get_object(self, key: str, version_id: str | None = None) -> bytes:
        if version_id:
            raise RuntimeError("Local filesystem provider is not versioned; pinned restore is unavailable")
        dest = (self.root / key).resolve()
        if not dest.exists():
            raise FileNotFoundError(f"Object {key!r} not found")
        return dest.read_bytes()

    def attempt_locked_delete(self, key: str, version_id: str | None = None) -> bool:
        dest = (self.root / key).resolve()
        if key in self._locked:
            try:
                dest.unlink()
                return False
            except PermissionError:
                return True
        return True

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered", version_id: str | None = None) -> bool:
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
        self._versions: dict[str, str | None] = {}

    def _require_manifest_key(self) -> bytes:
        if not self.manifest_key:
            raise RuntimeError(
                "Manifest signing key required: set CITADEL_WORM_MANIFEST_KEY (>=32 bytes) "
                "so restores can authenticate snapshot metadata"
            )
        return self.manifest_key

    def _upload(self, key: str, body: bytes) -> str | None:
        sha_b64 = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
        vid = self.provider.upload_object(key, body, sha_b64)
        self._versions[key] = vid
        return vid

    def upload_snapshot(self, estate_dir: Path, prefix: str) -> dict[str, str]:
        self.provider.verify_lock_enabled()
        self._require_manifest_key()
        files: dict[str, dict] = {}
        result: dict[str, str] = {}
        clean_prefix = prefix.strip("/")
        for p in sorted(estate_dir.rglob("*")):
            if not p.is_file() or p.is_symlink():
                continue
            rel = p.relative_to(estate_dir).as_posix()
            raw = p.read_bytes()
            sha_hex = hashlib.sha256(raw).hexdigest()
            vid = self._upload(f"{clean_prefix}/{rel}", raw)
            files[rel] = {"sha256": sha_hex, "version_id": vid}
            result[rel] = sha_hex
        manifest_bytes = json.dumps(
            {"citadel_manifest_version": 2, "files": files}, sort_keys=True
        ).encode("utf-8")
        self._upload(f"{clean_prefix}/_manifest.sha256.json", manifest_bytes)
        sig_bytes = hmac.new(self.manifest_key, manifest_bytes, hashlib.sha256).hexdigest().encode("ascii")
        self._upload(f"{clean_prefix}/_manifest.sha256.json.sig", sig_bytes)
        return result

    def attempt_locked_delete(self, key: str) -> bool:
        return self.provider.attempt_locked_delete(key, self._versions.get(key))

    def attempt_locked_overwrite(self, key: str, payload: bytes = b"tampered") -> bool:
        return self.provider.attempt_locked_overwrite(key, payload, self._versions.get(key))

    @staticmethod
    def _parse_manifest(manifest_bytes: bytes) -> dict[str, tuple[str, str | None]]:
        data = json.loads(manifest_bytes.decode("utf-8"))
        if isinstance(data, dict) and isinstance(data.get("files"), dict):
            return {
                rel: (entry["sha256"], entry.get("version_id"))
                for rel, entry in data["files"].items()
            }
        # v1 manifests: flat {path: sha256}, no pinned versions
        return {rel: (sha, None) for rel, sha in data.items()}

    def _authentic_pair(self, manifest_bytes: bytes, sig_bytes: bytes, key: bytes) -> bool:
        try:
            supplied_sig = sig_bytes.decode("ascii").strip()
        except UnicodeDecodeError:
            return False
        expected_sig = hmac.new(key, manifest_bytes, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected_sig, supplied_sig)

    def _fetch_authentic_manifest(self, prefix: str, key: bytes) -> tuple[bytes, str | None]:
        """Fetch the newest manifest whose signature verifies under the HMAC key.

        Reads the latest version first; if an attacker shadowed the manifest with a
        forged version, walks the backend's version history until an authentic
        (signed) manifest is found. Returns (manifest_bytes, version_id or None)."""
        clean_prefix = prefix.strip("/")
        mkey = f"{clean_prefix}/_manifest.sha256.json"
        skey = f"{clean_prefix}/_manifest.sha256.json.sig"
        try:
            latest_manifest = self.provider.get_object(mkey)
            latest_sig = self.provider.get_object(skey)
            if self._authentic_pair(latest_manifest, latest_sig, key):
                return latest_manifest, None
        except Exception:
            pass
        manifest_versions = self.provider.list_versions(mkey)
        sig_versions = self.provider.list_versions(skey)
        if not manifest_versions or not sig_versions:
            raise RuntimeError(
                f"Manifest signature verification failed for prefix {prefix!r}: "
                f"snapshot metadata is not authentic and the backend keeps no version history to recover from"
            )
        for mvid in manifest_versions:
            try:
                mb = self.provider.get_object(mkey, mvid)
            except Exception:
                continue
            for svid in sig_versions:
                try:
                    sb = self.provider.get_object(skey, svid)
                except Exception:
                    continue
                if self._authentic_pair(mb, sb, key):
                    return mb, mvid
        raise RuntimeError(
            f"Manifest signature verification failed for prefix {prefix!r}: "
            f"no authentic manifest version found in backend history"
        )

    def restore_snapshot(self, prefix: str, target_dir: Path) -> tuple[int, int]:
        self.provider.verify_lock_enabled()
        key = self._require_manifest_key()
        clean_prefix = prefix.strip("/")
        manifest_bytes, manifest_vid = self._fetch_authentic_manifest(prefix, key)
        if manifest_vid:
            self.provider.verify_version_retained(f"{clean_prefix}/_manifest.sha256.json", manifest_vid)
        entries = self._parse_manifest(manifest_bytes)
        target_root = target_dir.resolve()
        target_root.mkdir(parents=True, exist_ok=True)
        for p in target_root.rglob("*"):
            if p.is_file():
                p.unlink()
        verified = 0
        for rel_name, (expected_sha, version_id) in entries.items():
            dest = (target_root / rel_name).resolve()
            if dest == target_root or target_root not in dest.parents:
                raise ValueError(f"Unsafe manifest path rejected: {rel_name!r}")
            obj_key = f"{clean_prefix}/{rel_name}"
            if version_id:
                self.provider.verify_version_retained(obj_key, version_id)
            data = self.provider.get_object(obj_key, version_id)
            if hashlib.sha256(data).hexdigest() != expected_sha:
                raise RuntimeError(f"SHA-256 verification failed for {rel_name!r}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            verified += 1
        return verified, len(entries)


# Backward compatibility alias
S3WormVault = WormVault


# ============================================================================
# Local S3 Exercise Server (for offline testing)
# ============================================================================

class LocalS3WormServer:
    """In-process S3 Object Lock server for exercising real boto3 S3 WORM workflows offline.

    Models real S3 versioned-bucket semantics: every PUT creates a new version;
    a retained version cannot be deleted or modified, but an attacker with write
    access CAN shadow the latest version with a new unretained one. Clients must
    pin restores by version id, exactly like against live AWS."""

    def __init__(self, bucket: str = "citadel-worm-vault", object_lock_enabled: bool = True):
        self.bucket = bucket
        self.object_lock_enabled = object_lock_enabled
        # key -> list of versions (oldest first); each version is
        # {"vid", "body", "etag", "mode", "retain_until", "delete_marker"}
        self.objects: dict[str, list[dict]] = {}
        self.lock = threading.Lock()
        self._vid_counter = itertools.count(1)
        parent = self

        def _new_vid() -> str:
            return f"v{next(parent._vid_counter):08d}{uuid.uuid4().hex[:8]}"

        def _new_ts() -> datetime:
            # Monotonic, deterministic timestamps so newest-first ordering is stable.
            return datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=next(parent._vid_counter))

        class Handler(BaseHTTPRequestHandler):
            def _query(self) -> dict[str, list[str]]:
                return parse_qs(urlparse(self.path).query, keep_blank_values=True)

            def _key_and_parts(self) -> tuple[list[str], dict[str, list[str]]]:
                parsed = urlparse(self.path)
                parts = parsed.path.lstrip("/").split("/", 1)
                return parts, parse_qs(parsed.query, keep_blank_values=True)

            def _latest(self, key: str) -> dict | None:
                versions = parent.objects.get(key) or []
                return versions[-1] if versions else None

            def do_GET(self):
                parsed = urlparse(self.path)
                parts, query = self._key_and_parts()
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
                if not key and "versions" in query:
                    self._list_versions(query.get("prefix", [""])[0])
                    return
                if not key and "retention" in query:
                    self._xml_error(400, "InvalidRequest", "Retention requires a key")
                    return
                version_id = query.get("versionId", [None])[0]
                with parent.lock:
                    if version_id:
                        item = next((v for v in (parent.objects.get(key) or []) if v["vid"] == version_id), None)
                    else:
                        item = self._latest(key)
                if not item or item.get("delete_marker"):
                    self._xml_error(404, "NoSuchKey", "Key not found")
                    return
                if "retention" in query:
                    if item.get("mode") not in ("GOVERNANCE", "COMPLIANCE"):
                        self._xml_error(404, "NoSuchObjectLockConfiguration",
                                        "The specified object does not have an Object Lock configuration")
                        return
                    body = (
                        '<?xml version="1.0" encoding="UTF-8"?>'
                        '<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                        f'<Mode>{item["mode"]}</Mode>'
                        f'<RetainUntilDate>{item["retain_until"]}</RetainUntilDate>'
                        '</Retention>'
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/xml")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                data = item["body"]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("ETag", f'"{item["etag"]}"')
                self.send_header("x-amz-version-id", item["vid"])
                if item.get("mode"):
                    self.send_header("x-amz-object-lock-mode", item["mode"])
                    self.send_header("x-amz-object-lock-retain-until-date", item["retain_until"])
                self.end_headers()
                self.wfile.write(data)

            def _list_versions(self, prefix: str):
                with parent.lock:
                    entries = [
                        (key, v)
                        for key, versions in parent.objects.items()
                        if key.startswith(prefix)
                        for v in versions
                    ]
                entries.sort(key=lambda kv: kv[1].get("created") or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
                root = ET.Element("ListVersionsResult", xmlns="http://s3.amazonaws.com/doc/2006-03-01/")
                ET.SubElement(root, "Name").text = parent.bucket
                ET.SubElement(root, "Prefix").text = prefix
                ET.SubElement(root, "IsTruncated").text = "false"
                seen_latest: set[str] = set()
                for key, v in entries:
                    if key not in seen_latest:
                        is_latest = "true"
                        seen_latest.add(key)
                    else:
                        is_latest = "false"
                    ts = (v.get("created") or datetime.min.replace(tzinfo=timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
                    if v.get("delete_marker"):
                        el = ET.SubElement(root, "DeleteMarker")
                        ET.SubElement(el, "Key").text = key
                        ET.SubElement(el, "VersionId").text = v["vid"]
                        ET.SubElement(el, "IsLatest").text = is_latest
                        ET.SubElement(el, "LastModified").text = ts
                        continue
                    el = ET.SubElement(root, "Version")
                    ET.SubElement(el, "Key").text = key
                    ET.SubElement(el, "VersionId").text = v["vid"]
                    ET.SubElement(el, "IsLatest").text = is_latest
                    ET.SubElement(el, "LastModified").text = ts
                    ET.SubElement(el, "ETag").text = f'"{v["etag"]}"'
                    ET.SubElement(el, "Size").text = str(len(v["body"]))
                    ET.SubElement(el, "StorageClass").text = "STANDARD"
                payload = ET.tostring(root, encoding="utf-8", xml_declaration=True)
                self.send_response(200)
                self.send_header("Content-Type", "application/xml")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            def do_PUT(self):
                parsed = urlparse(self.path)
                parts, _query = self._key_and_parts()
                if parts[0] != parent.bucket or len(parts) < 2:
                    self._xml_error(404, "NoSuchBucket", "Invalid target")
                    return
                key = parts[1]
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                mode = self.headers.get("x-amz-object-lock-mode", "")
                retain_until = self.headers.get("x-amz-object-lock-retain-until-date", "")
                if bool(mode) != bool(retain_until) or (mode and mode not in ("GOVERNANCE", "COMPLIANCE")):
                    self._xml_error(400, "InvalidRequest", "Valid Object Lock headers required when supplied")
                    return
                # Real S3: a PUT with write access always succeeds as a NEW version,
                # even when the latest version is retained. The retained version stays
                # untouched; only a pinned read reveals the shadowing.
                etag = hashlib.md5(body).hexdigest()
                vid = _new_vid()
                created = _new_ts()
                with parent.lock:
                    parent.objects.setdefault(key, []).append({
                        "vid": vid,
                        "body": body,
                        "etag": etag,
                        "mode": mode,
                        "retain_until": retain_until,
                        "created": created,
                    })
                self.send_response(200)
                self.send_header("ETag", f'"{etag}"')
                self.send_header("x-amz-version-id", vid)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self):
                parts, query = self._key_and_parts()
                key = parts[1] if len(parts) > 1 else ""
                version_id = query.get("versionId", [None])[0]
                with parent.lock:
                    versions = parent.objects.get(key) or []
                    if version_id:
                        item = next((v for v in versions if v["vid"] == version_id), None)
                        if item is None:
                            self._xml_error(404, "NoSuchVersion", "Version not found")
                            return
                        if item.get("mode") in ("GOVERNANCE", "COMPLIANCE"):
                            self._xml_error(403, "AccessDenied", "Object Lock prevents deletion while retained")
                            return
                        versions.remove(item)
                    else:
                        # Real S3: deleting without a version id inserts a delete marker
                        # (shadowing), it does not touch retained versions.
                        versions.append({"vid": _new_vid(), "delete_marker": True, "created": _new_ts()})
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

            # --- Shadow-attack regression (mirrors live AWS S3 findings 2026-12-20) ---
            # An attacker with plain write access cannot delete or modify retained
            # versions, but CAN shadow the latest version: new unretained versions,
            # delete markers, and a garbage manifest on top. Pinned restores must
            # ignore all of it and recover the authentic snapshot.
            raw = make_s3_client(cfg)
            vault.upload_snapshot(src, "snap-shadow")
            raw.put_object(Bucket=cfg.bucket, Key="snap-shadow/a.txt", Body=b"shadow-tampered")
            raw.delete_object(Bucket=cfg.bucket, Key="snap-shadow/nested/b.txt")
            raw.put_object(Bucket=cfg.bucket, Key="snap-shadow/_manifest.sha256.json",
                           Body=b'{"forged": "manifest"}')
            assert vault.attempt_locked_delete("snap-shadow/a.txt"), "pinned retained version was deletable"
            assert vault.attempt_locked_overwrite("snap-shadow/a.txt"), "pinned retained version was mutable"
            shadow_dst = base / "dst-shadow"
            s_verified, s_expected = vault.restore_snapshot("snap-shadow", shadow_dst)
            assert s_verified == s_expected == 2
            assert (shadow_dst / "a.txt").read_text() == "alpha"
            assert (shadow_dst / "nested" / "b.txt").read_text() == "beta"
            # A wrong key must still fail even with version history to walk.
            wrong_key_vault = WormVault(provider, manifest_key=b"y" * 48)
            try:
                wrong_key_vault.restore_snapshot("snap-shadow", base / "dst-shadow-wrongkey")
                raise AssertionError("wrong-key restore of shadowed snapshot was accepted")
            except RuntimeError as exc:
                assert "signature" in str(exc).lower()

            # Forged manifest
            with srv.lock:
                srv.objects["snap-1/_manifest.sha256.json"][-1]["body"] = b'{"a.txt": "' + b"0" * 64 + b'"}'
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

    print("[PASS] worm_vault self-test verified S3 Object Lock and local filesystem providers, pinned-version restore under shadow attack, delete/overwrite rejection, manifest signing, and nested SHA-256 restore")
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
        clean_prefix = args.prefix.strip("/")
        pinned = vault._versions.get(f"{clean_prefix}/_manifest.sha256.json")
        print(f"Backed up {len(manifest)} file(s) to {provider.provider_name}/{clean_prefix} ({cfg.mode}, {cfg.retain_days}d)")
        if pinned:
            print(f"Manifest version id: {pinned} (record this; restores pin by version and recover authentic manifests from version history)")
        return 0
    if args.command == "restore":
        verified, expected = vault.restore_snapshot(args.prefix, args.dest)
        print(f"Restored and SHA-256 verified {verified}/{expected} file(s) into {args.dest}")
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
