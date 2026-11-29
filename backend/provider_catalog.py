from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
from urllib.parse import urlsplit


CATALOG_PATH = Path(__file__).with_name("reference_data") / "india_payment_providers.json"
VPA_CAVEAT = (
    "A recognized UPI handle identifies a provider association only. "
    "It does not establish regulatory approval. It also does not verify the "
    "payee, account owner, or payment request."
)
DOMAIN_CAVEAT = (
    "This official-domain reference confirms a brand or product association "
    "only. It does not establish regulatory approval, authenticate an "
    "installed app, or guarantee that a page, redirect, or payment request is safe."
)


@lru_cache(maxsize=1)
def payment_provider_catalog() -> dict:
    try:
        catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"Could not load payment-provider reference data from {CATALOG_PATH}"
        ) from error

    if (
        not isinstance(catalog, dict)
        or catalog.get("schema_version") != 1
        or not isinstance(catalog.get("updated_on"), str)
        or not isinstance(catalog.get("coverage"), str)
        or not isinstance(catalog.get("caveat"), str)
        or not isinstance(catalog.get("providers"), list)
    ):
        raise RuntimeError("Payment-provider reference data has an invalid schema")

    seen_provider_ids: set[str] = set()
    for provider in catalog["providers"]:
        provider_status = (
            provider.get("status")
            if isinstance(provider, dict)
            else None
        )
        if (
            not isinstance(provider, dict)
            or not isinstance(provider.get("id"), str)
            or not provider["id"]
            or not isinstance(provider.get("name"), str)
            or not provider["name"]
            or not isinstance(provider.get("category"), str)
            or not isinstance(provider_status, str)
            or provider_status not in {"verified", "unverified"}
            or not isinstance(provider.get("reviewed_on"), str)
        ):
            raise RuntimeError("Payment-provider reference data contains an invalid provider")
        if provider["id"] in seen_provider_ids:
            raise RuntimeError(
                f"Payment-provider reference data duplicates {provider['id']}"
            )
        seen_provider_ids.add(provider["id"])

        sources = provider.get("sources")
        if not isinstance(sources, list):
            raise RuntimeError(
                f"Payment-provider reference data has no sources for {provider['id']}"
            )
        source_ids = set()
        for source in sources:
            if (
                not isinstance(source, dict)
                or not isinstance(source.get("id"), str)
                or not isinstance(source.get("name"), str)
                or not isinstance(source.get("url"), str)
                or not source["url"].startswith("https://")
                or not isinstance(source.get("checked_on"), str)
                or source["id"] in source_ids
            ):
                raise RuntimeError(
                    f"Payment-provider reference data has an invalid source for {provider['id']}"
                )
            source_ids.add(source["id"])

        if provider["status"] == "verified" and not sources:
            raise RuntimeError(
                f"Verified provider {provider['id']} has no source records"
            )

        for field in ("official_domains", "upi_handles"):
            entries = provider.get(field)
            if not isinstance(entries, list):
                raise RuntimeError(
                    f"Payment-provider reference data has invalid {field} for {provider['id']}"
                )
            for entry in entries:
                entry_status = (
                    entry.get("status")
                    if isinstance(entry, dict)
                    else None
                )
                if (
                    not isinstance(entry, dict)
                    or not isinstance(entry_status, str)
                    or entry_status not in {"verified", "unverified"}
                ):
                    raise RuntimeError(
                        f"Payment-provider reference data has an invalid {field} entry "
                        f"for {provider['id']}"
                    )
                if entry_status == "verified":
                    expected_value = (
                        entry.get("domain")
                        if field == "official_domains"
                        else entry.get("suffix")
                    )
                    if not isinstance(expected_value, str) or not expected_value:
                        raise RuntimeError(
                            f"Verified {field} entry for {provider['id']} "
                            "must have a value"
                        )
                    entry_source_ids = entry.get("source_ids")
                    if (
                        not isinstance(entry_source_ids, list)
                        or not entry_source_ids
                        or any(
                            not isinstance(source_id, str)
                            or source_id not in source_ids
                            for source_id in entry_source_ids
                        )
                    ):
                        raise RuntimeError(
                            f"Verified {field} entry for {provider['id']} "
                            "must reference existing source records"
                        )

    return catalog


def _sources_for(provider: dict, source_ids: list[str]) -> list[dict]:
    sources_by_id = {
        source["id"]: source
        for source in provider.get("sources", [])
        if isinstance(source, dict) and isinstance(source.get("id"), str)
    }
    return [
        {
            "name": sources_by_id[source_id]["name"],
            "url": sources_by_id[source_id]["url"],
            "checked_on": sources_by_id[source_id]["checked_on"],
        }
        for source_id in source_ids
        if source_id in sources_by_id
    ]


def _provider_reference(
    provider: dict,
    *,
    matched_by: str,
    matched_value: str,
    source_ids: list[str],
) -> dict:
    return {
        "id": provider["id"],
        "name": provider["name"],
        "category": provider["category"],
        "matched_by": matched_by,
        "matched_value": matched_value,
        "sources": _sources_for(provider, source_ids),
        "reviewed_on": provider["reviewed_on"],
        "caveat": DOMAIN_CAVEAT if matched_by == "official_domain" else VPA_CAVEAT,
    }


def providers_for_domain(url: str) -> list[dict]:
    hostname = (urlsplit(url).hostname or "").lower().rstrip(".")
    if not hostname:
        return []

    matches = []
    for provider in payment_provider_catalog()["providers"]:
        if provider.get("status") != "verified":
            continue
        for domain in provider.get("official_domains", []):
            if (
                not isinstance(domain, dict)
                or domain.get("status") != "verified"
                or not isinstance(domain.get("domain"), str)
            ):
                continue
            official_domain = domain["domain"].lower().rstrip(".")
            if hostname == official_domain or hostname.endswith(f".{official_domain}"):
                matches.append(
                    _provider_reference(
                        provider,
                        matched_by="official_domain",
                        matched_value=official_domain,
                        source_ids=domain.get("source_ids", []),
                    )
                )
                break

    return matches


def provider_reference_for_vpa(vpa: str) -> dict:
    parts = vpa.strip().lower().rsplit("@", 1)
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return {
            "matches": [],
            "caveat": VPA_CAVEAT,
        }

    suffix = parts[1]
    matches = []
    for provider in payment_provider_catalog()["providers"]:
        if provider.get("status") != "verified":
            continue
        for handle in provider.get("upi_handles", []):
            if (
                isinstance(handle, dict)
                and handle.get("suffix") == suffix
                and handle.get("status") == "verified"
            ):
                matches.append(
                    _provider_reference(
                        provider,
                        matched_by="upi_handle_suffix",
                        matched_value=suffix,
                        source_ids=handle.get("source_ids", []),
                    )
                )

    return {
        "matches": matches,
        "caveat": VPA_CAVEAT,
    }
