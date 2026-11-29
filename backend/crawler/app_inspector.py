import zipfile
from pathlib import Path

MAX_APK_ENTRIES = 50_000
MAX_APK_UNCOMPRESSED_BYTES = 512 * 1024 * 1024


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

            if not (traditional_signed or signing_block_marker):
                raise ValueError("Invalid APK: missing APK signature markers")
    except (zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        raise ValueError(f"Invalid APK archive: {error}") from error

    with zipfile.ZipFile(apk_path, "r") as archive:
        names = archive.namelist()
        suspicious_permissions = [
            permission for permission in (
                "SEND_SMS", "READ_SMS", "REQUEST_INSTALL_PACKAGES",
                "SYSTEM_ALERT_WINDOW", "QUERY_ALL_PACKAGES",
            )
            if any(permission in name for name in names)
        ]
        return {
            "filename": apk_path.name,
            "size_bytes": apk_path.stat().st_size,
            "has_manifest": "AndroidManifest.xml" in names,
            "dex_files": len([name for name in names if name.endswith(".dex")]),
            "native_libraries": len([name for name in names if name.startswith("lib/")]),
            "suspicious_permission_markers": suspicious_permissions,
        }
