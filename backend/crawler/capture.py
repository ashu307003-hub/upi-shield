import asyncio
import hashlib
import ipaddress
import json
import socket
from pathlib import Path
from urllib.parse import urlparse

from playwright.async_api import Browser, Playwright, async_playwright
from backend.config import get_settings

OUT = Path("data/captures")
_playwright: Playwright | None = None
_browser: Browser | None = None
_browser_lock = asyncio.Lock()


def _allowlist_entries() -> list[str]:
    return [
        entry.strip().lower().rstrip(".")
        for entry in get_settings().crawl_allowlist.split(",")
        if entry.strip()
    ]


def _host_is_allowlisted(hostname: str) -> bool:
    host = (hostname or "").lower().rstrip(".")
    if not host:
        return False
    for entry in _allowlist_entries():
        entry_host = urlparse(entry if "://" in entry else f"//{entry}").hostname or entry
        entry_host = entry_host.lower().strip("[]").rstrip(".")
        if host == entry_host or host.endswith(f".{entry_host}"):
            return True
    return False


def _validate_url(url: str) -> tuple[str, str]:
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only http(s) URLs are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL credentials are not allowed")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("URL must include a hostname")
    if not _host_is_allowlisted(hostname):
        raise ValueError(f"Host is not in the crawl allowlist: {hostname}")
    return parsed.scheme.lower(), hostname.lower().rstrip(".")


def _allowlisted_loopback(hostname: str) -> bool:
    entries = _allowlist_entries()
    host = hostname.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return host in entries or any(host.endswith(f".{entry}") for entry in entries)
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return address.is_loopback and any(
        entry.strip("[]").lower() == str(address)
        for entry in entries
    )


async def _validate_destination(url: str) -> None:
    scheme, hostname = _validate_url(url)
    try:
        port = urlparse(url).port
        if port is None:
            port = 443 if scheme == "https" else 80
        results = await asyncio.to_thread(
            socket.getaddrinfo,
            hostname,
            port,
            type=socket.SOCK_STREAM,
        )
    except (socket.gaierror, UnicodeError) as error:
        raise ValueError(f"DNS resolution failed for {hostname}: {error}") from error
    except (OverflowError, ValueError) as error:
        raise ValueError(f"Invalid destination port for {hostname}") from error

    addresses = {
        str(item[4][0]).split("%", 1)[0]
        for item in results
        if item[4] and item[4][0]
    }
    if not addresses:
        raise ValueError(f"DNS resolution failed for {hostname}: no addresses returned")

    for address_text in addresses:
        try:
            address = ipaddress.ip_address(address_text)
        except ValueError as error:
            raise ValueError(f"DNS returned an invalid IP for {hostname}") from error
        if address.is_loopback:
            if not _allowlisted_loopback(hostname):
                raise ValueError(f"Loopback destination blocked: {hostname}")
        elif not address.is_global:
            raise ValueError(f"Non-public destination blocked: {hostname} ({address})")


async def _block_websocket(websocket) -> None:
    await websocket.close(code=1008, reason="WebSocket traffic is disabled during capture")


async def _install_context_guards(context, request_handler) -> None:
    await context.route("**/*", request_handler)
    await context.route_web_socket("**/*", _block_websocket)


async def _get_browser() -> Browser:
    global _playwright, _browser

    if _browser is not None and _browser.is_connected():
        return _browser

    async with _browser_lock:
        if _browser is not None and _browser.is_connected():
            return _browser

        if _playwright is None:
            _playwright = await async_playwright().start()

        _browser = await _playwright.chromium.launch(
            headless=True,
            args=[
                "--disable-blink-features=AutomationControlled",
                "--disable-dev-shm-usage",
            ],
        )

        return _browser


async def close_capture_browser() -> None:
    global _playwright, _browser

    browser, playwright = _browser, _playwright
    _browser = None
    _playwright = None

    try:
        if browser is not None:
            await browser.close()
    finally:
        if playwright is not None:
            await playwright.stop()


async def capture(url: str, timeout_ms: int = 20000, output_dir: Path = OUT) -> dict:
    await _validate_destination(url)
    output_dir.mkdir(parents=True, exist_ok=True)
    url_id = hashlib.sha1(url.encode()).hexdigest()[:16]
    shot_path = output_dir / f"{url_id}.png"
    dom_path = output_dir / f"{url_id}.html"
    net_path = output_dir / f"{url_id}.json"

    browser = await _get_browser()
    ctx = await browser.new_context(
        viewport={"width": 1366, "height": 900},
        locale="en-IN",
        service_workers="block",
    )
    try:
        requests_log: list[dict[str, str]] = []
        responses_log: list[dict[str, object]] = []

        async def enforce_request(route, request):
            try:
                await _validate_destination(request.url)
            except (ValueError, OSError) as error:
                requests_log.append({
                    "url": request.url,
                    "method": request.method,
                    "resource": request.resource_type,
                    "blocked": str(error),
                })
                await route.abort("blockedbyclient")
                return
            await route.continue_()

        await _install_context_guards(ctx, enforce_request)
        page = await ctx.new_page()
        page.on("request", lambda request: requests_log.append({"url": request.url, "method": request.method, "resource": request.resource_type}))
        page.on("response", lambda response: responses_log.append({"url": response.url, "status": response.status, "resource": response.request.resource_type}))
        result = {"url": url, "url_id": url_id, "ok": False, "requests": str(net_path)}
        try:
            resp = await page.goto(url, timeout=timeout_ms, wait_until="load")
            await page.screenshot(path=str(shot_path), full_page=True)
            html = await page.content()
            dom_path.write_text(html, encoding="utf-8")
            net_path.write_text(json.dumps({"requests": requests_log, "responses": responses_log}, indent=2), encoding="utf-8")
            result.update({
                "ok": True, "status": resp.status if resp else None, "final_url": page.url,
                "title": await page.title(), "screenshot": str(shot_path), "dom": str(dom_path),
                "network": str(net_path), "redirects": [{"url": r["url"], "status": r["status"]} for r in responses_log if r["resource"] == "document"],
            })
        except Exception as error:
            result["error"] = str(error)
    finally:
        await ctx.close()

    return result


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m backend.crawler.capture https://authorized.example")
    print(json.dumps(asyncio.run(capture(sys.argv[1])), indent=2))
