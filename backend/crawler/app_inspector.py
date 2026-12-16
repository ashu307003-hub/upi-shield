from dataclasses import dataclass
from functools import lru_cache
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import zipfile

MAX_APK_ENTRIES = 50_000
MAX_APK_UNCOMPRESSED_BYTES = 512 * 1024 * 1024
ANDROID_APP_CATALOG_PATH = (
    Path(__file__).with_name("reference_data") / "android_app_signers.json"
)
ANDROID_TOOL_TIMEOUT_SECONDS = 30

_SIGNER_DIGEST_PATTERN = re.compile(
    r"^(?:V\d+(?:\.\d+)? )?Signer:?(?: \([^)]*\))? "
    r"certificate SHA-256 digest: ([0-9a-f]{64})$",
    re.IGNORECASE | re.MULTILINE,
)
_VERIFIED_SCHEME_PATTERN = re.compile(
    r"^Verified using .+: true$",
    re.IGNORECASE | re.MULTILINE,
)
_PACKAGE_PATTERN = re.compile(
    r"^package:\s+name='([^']+)'",
    re.MULTILINE,
)


@dataclass(frozen=True)
class _AndroidTools:
    java: str | None
    apksigner_jar: Path | None
    aapt: Path | None


@lru_cache(maxsize=1)
def _trusted_app_catalog() -> dict[str, dict]:
    try:
        catalog = json.loads(ANDROID_APP_CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"Could not load Android app signer references from "
            f"{ANDROID_APP_CATALOG_PATH}"
        ) from error

    if (
        not isinstance(catalog, dict)
        or catalog.get("schema_version") != 1
        or not isinstance(catalog.get("apps"), list)
    ):
        raise RuntimeError("Android app signer reference data has an invalid schema")

    apps: dict[str, dict] = {}
    for app in catalog["apps"]:
        if (
            not isinstance(app, dict)
            or not isinstance(app.get("package_name"), str)
            or not app["package_name"]
            or not isinstance(app.get("name"), str)
            or not isinstance(app.get("signer_sha256_digests"), list)
            or not app["signer_sha256_digests"]
            or any(
                not isinstance(digest, str)
                or re.fullmatch(r"[0-9a-f]{64}", digest) is None
                for digest in app["signer_sha256_digests"]
            )
            or app["package_name"] in apps
        ):
            raise RuntimeError("Android app signer reference data contains an invalid app")
        apps[app["package_name"]] = app

    return apps


def _find_android_tools() -> _AndroidTools:
    sdk_roots: list[Path] = []
    for variable in ("ANDROID_SDK_ROOT", "ANDROID_HOME"):
        value = os.environ.get(variable)
        if value:
            sdk_roots.append(Path(value).expanduser())
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        sdk_roots.append(Path(local_app_data) / "Android" / "Sdk")
    sdk_roots.append(Path.home() / "Android" / "Sdk")

    java = shutil.which("java")
    if not java:
        java_home = os.environ.get("JAVA_HOME")
        if java_home:
            java_name = "java.exe" if os.name == "nt" else "java"
            java_path = Path(java_home) / "bin" / java_name
            if java_path.is_file():
                java = str(java_path)
    if not java and os.name == "nt":
        program_files = Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        studio_java = (
            program_files / "Android" / "Android Studio" / "jbr" / "bin" / "java.exe"
        )
        if studio_java.is_file():
            java = str(studio_java)

    apksigner_jar = None
    aapt = None
    seen_roots: set[Path] = set()
    for sdk_root in sdk_roots:
        resolved_root = sdk_root.resolve()
        if resolved_root in seen_roots:
            continue
        seen_roots.add(resolved_root)
        build_tools = sdk_root / "build-tools"
        if not build_tools.is_dir():
            continue
        directories = sorted(
            (directory for directory in build_tools.iterdir() if directory.is_dir()),
            key=lambda directory: directory.name,
            reverse=True,
        )
        for directory in directories:
            if apksigner_jar is None:
                candidate_jar = directory / "lib" / "apksigner.jar"
                if candidate_jar.is_file():
                    apksigner_jar = candidate_jar
            if aapt is None:
                executable = "aapt.exe" if os.name == "nt" else "aapt"
                candidate_aapt = directory / executable
                if candidate_aapt.is_file():
                    aapt = candidate_aapt

    return _AndroidTools(java, apksigner_jar, aapt)


def _run_android_command(command: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        command,
        capture_output=True,
        text=True,
        timeout=ANDROID_TOOL_TIMEOUT_SECONDS,
        check=False,
    )


def _read_package_name(apk_path: Path, aapt: Path | None) -> str | None:
    if aapt is None:
        return None
    try:
        result = _run_android_command(
            [str(aapt), "dump", "badging", str(apk_path)]
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    match = _PACKAGE_PATTERN.search(result.stdout)
    return match.group(1) if match else None


def _verify_apk_signature(
    apk_path: Path,
    tools: _AndroidTools,
) -> tuple[str, list[str]]:
    if tools.java is None or tools.apksigner_jar is None:
        return "not_performed", []
    try:
        result = _run_android_command(
            [
                tools.java,
                "-jar",
                str(tools.apksigner_jar),
                "verify",
                "--verbose",
                "--print-certs",
                str(apk_path),
            ]
        )
    except (OSError, subprocess.TimeoutExpired):
        return "not_performed", []

    output = f"{result.stdout}\n{result.stderr}"
    if result.returncode != 0:
        return "failed", []

    digests = sorted(
        {
            digest.lower()
            for digest in _SIGNER_DIGEST_PATTERN.findall(output)
        }
    )
    if not digests or not _VERIFIED_SCHEME_PATTERN.search(output):
        return "not_performed", []
    return "verified", digests


def _verification_result(
    apk_path: Path,
    tools: _AndroidTools,
) -> dict:
    package_name = _read_package_name(apk_path, tools.aapt)
    signature_verification, signer_digests = _verify_apk_signature(
        apk_path,
        tools,
    )
    reference = _trusted_app_catalog().get(package_name or "")
    reference_digests = (
        set(reference["signer_sha256_digests"])
        if reference is not None
        else set()
    )
    reference_match = (
        signature_verification == "verified"
        and reference is not None
        and bool(signer_digests)
        and set(signer_digests).issubset(reference_digests)
    )

    limitations = []
    if signature_verification == "not_performed":
        limitations.append(
            "Android SDK Build Tools and Java were unavailable or could not "
            "complete verification; the signature was not verified."
        )
    elif signature_verification == "failed":
        limitations.append(
            "The cryptographic APK signature check failed; this alone does not "
            "establish whether the app is malicious."
        )
    if package_name is None:
        limitations.append(
            "The Android package name could not be read, so no app reference "
            "could be matched."
        )
    elif not reference_match:
        limitations.append(
            "No trusted package-and-signer reference match was established; "
            "unknown does not mean fake."
        )
    else:
        limitations.append(
            "The match is based on one Play-installed reference copy and may "
            "need updating if the publisher changes signing certificates."
        )
    limitations.extend(
        [
            "Permissions are not decoded from the Android manifest.",
            "The app is not executed or scanned for malicious behavior.",
        ]
    )

    return {
        "package_name": package_name,
        "signer_sha256_digests": signer_digests,
        "signature_verification": signature_verification,
        "publisher_verification": "verified" if reference_match else "unknown",
        "authenticity_status": "verified_match" if reference_match else "unknown",
        "reference_match": reference_match,
        "reference_app_name": reference["name"] if reference_match else None,
        "verification_limitations": limitations,
    }


def inspect_apk(path: str | Path) -> dict:
    """Extract safe static metadata from an APK without executing it."""
    apk_path = Path(path)
    if apk_path.suffix.lower() != ".apk":
        raise ValueError("Only .apk files are supported")
    if not apk_path.is_file():
        raise FileNotFoundError(apk_path)

    if not zipfile.is_zipfile(apk_path):
        raise ValueError("Invalid APK: not a valid ZIP archive")

    try:
        with zipfile.ZipFile(apk_path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_APK_ENTRIES:
                raise ValueError("Invalid APK: too many archive members")
            names: list[str] = []
            seen: set[str] = set()
            uncompressed_size = 0
            for info in infos:
                name = info.filename
                if (
                    not name
                    or "\x00" in name
                    or name.startswith("/")
                    or "\\" in name
                    or ".." in name.replace("\\", "/").split("/")
                ):
                    raise ValueError("Invalid APK: unsafe archive member name")
                if name in seen:
                    raise ValueError("Invalid APK: duplicate archive member")
                seen.add(name)
                names.append(name)
                uncompressed_size += info.file_size
                if uncompressed_size > MAX_APK_UNCOMPRESSED_BYTES:
                    raise ValueError("Invalid APK: uncompressed size limit exceeded")
                if info.flag_bits & 0x1:
                    raise ValueError("Invalid APK: encrypted archive members are not supported")
            bad_member = archive.testzip()
            if bad_member is not None:
                raise ValueError(f"Invalid APK: corrupted archive member ({bad_member})")

            if "AndroidManifest.xml" not in names:
                raise ValueError("Invalid APK: missing AndroidManifest.xml")
            if not any(name.startswith("classes") and name.endswith(".dex") for name in names):
                raise ValueError("Invalid APK: missing DEX file")

            upper_names = {name.upper() for name in names}
            traditional_signed = (
                "META-INF/MANIFEST.MF" in upper_names
                and any(
                    name.startswith("META-INF/")
                    and name.upper().endswith((".SF", ".RSA", ".DSA", ".EC"))
                    for name in upper_names
                )
            )

            signing_block_marker = False
            with apk_path.open("rb") as apk_file:
                overlap = b""
                while True:
                    chunk = apk_file.read(1024 * 1024)
                    if not chunk:
                        break
                    combined = overlap + chunk
                    if b"APK Sig Block 42" in combined:
                        signing_block_marker = True
                        break
                    overlap = chunk[-32:]

    except (zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        raise ValueError(f"Invalid APK archive: {error}") from error

    verification = _verification_result(apk_path, _find_android_tools())
    with zipfile.ZipFile(apk_path, "r") as archive:
        names = archive.namelist()
        return {
            "filename": apk_path.name,
            "size_bytes": apk_path.stat().st_size,
            "has_manifest": "AndroidManifest.xml" in names,
            "dex_files": len([name for name in names if name.endswith(".dex")]),
            "native_libraries": len([name for name in names if name.startswith("lib/")]),
            "signature_markers_present": traditional_signed or signing_block_marker,
            **verification,
        }
