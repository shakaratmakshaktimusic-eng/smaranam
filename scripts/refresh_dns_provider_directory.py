#!/usr/bin/env python3
"""Refresh Smaranam's DNS DoT hostname directory using Gemini Search grounding.

This script runs only in GitHub Actions. GEMINI_API_KEY is never sent to or embedded in Android.
It treats the model as a discovery assistant: official-source provenance, DNS hostname ownership,
TLS certificate validation and a live DNS-over-TLS transaction are checked before publishing.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import secrets
import socket
import ssl
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API_ROOT = "https://generativelanguage.googleapis.com/v1beta"
REQUIRED = {
    "cleanbrowsing_family": {
        "label": "CleanBrowsing Family",
        "suffix": "cleanbrowsing.org",
        "official": ("cleanbrowsing.org",),
    },
    "adguard_family": {
        "label": "AdGuard Family",
        "suffix": "adguard-dns.com",
        "official": ("adguard.com", "adguard-dns.io", "adguard-dns.com"),
    },
    "cloudflare_family": {
        "label": "Cloudflare Family",
        "suffix": "cloudflare-dns.com",
        "official": ("cloudflare.com",),
    },
}
EXCLUDED_NAME_PARTS = (
    "preview", "experimental", "embedding", "tts", "image", "live", "robotics",
    "computer-use", "aqa", "deep-research"
)


def request_json(url: str, *, method: str = "GET", payload: dict | None = None, timeout: int = 45, extra_headers: dict | None = None) -> dict:
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "Accept": "application/json",
                 "User-Agent": "Smaranam-DNS-Directory-Refresh/1"},
    )
    for header_name, header_value in (extra_headers or {}).items():
        request.add_header(header_name, header_value)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024:
            raise RuntimeError("Gemini response exceeded 2 MiB")
        return json.loads(raw.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        details = exc.read(4000).decode("utf-8", "replace")
        raise RuntimeError(f"Gemini HTTP {exc.code}: {details}") from exc


def model_rank(model: dict) -> tuple[int, int, int, str]:
    name = model.get("name", "").lower()
    match = re.search(r"gemini-(\d+)(?:\.(\d+))?", name)
    generation = (int(match.group(1)), int(match.group(2) or 0)) if match else (0, 0)
    suffix_rank = 0
    if "neon" in name:
        suffix_rank = 5
    elif "pro" in name:
        suffix_rank = 4
    elif "carbon" in name:
        suffix_rank = 3
    elif "flash" in name:
        suffix_rank = 2
    elif "lite" in name:
        suffix_rank = 1
    version = str(model.get("version", ""))
    return generation[0], generation[1], suffix_rank, version


def list_candidate_models(api_key: str) -> list[str]:
    url = f"{API_ROOT}/models?pageSize=1000"
    result = request_json(url, extra_headers={"x-goog-api-key": api_key})
    models = result.get("models", [])
    candidates = []
    for model in models:
        name = model.get("name", "")
        methods = model.get("supportedGenerationMethods", [])
        lowered = name.lower()
        if not name.startswith("models/gemini-") or "generateContent" not in methods:
            continue
        if any(part in lowered for part in EXCLUDED_NAME_PARTS):
            continue
        candidates.append(model)
    candidates.sort(key=model_rank, reverse=True)
    names = [m["name"] for m in candidates[:12]]
    if not names:
        raise RuntimeError("Gemini API listed no stable text models supporting generateContent")
    return names


def official_domain(provider_id: str, url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        return False
    host = parsed.hostname.lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain)
               for domain in REQUIRED[provider_id]["official"])


def decode_model_json(text: str) -> dict:
    content = text.strip()
    if content.startswith("```"):
        content = re.sub(r"^\`\`\`(?:json)?\s*", "", content, flags=re.IGNORECASE)
        content = re.sub(r"\s*\`\`\`$", "", content)
    start, end = content.find("{"), content.rfind("}")
    if start < 0 or end <= start:
        raise ValueError("Gemini did not return a JSON object")
    return json.loads(content[start:end + 1])


def ask_gemini(api_key: str, model: str) -> tuple[dict, dict]:
    prompt = """
You are discovering current DNS-over-TLS (DoT) endpoint hostnames for Smaranam, an Android
website-protection app. Use Google Search to consult only each provider's own official product
documentation or official support pages. Determine the exact currently supported FAMILY /
adult-filtering DNS-over-TLS hostname, not a generic resolver hostname.

Return exactly one JSON object, no Markdown, with this schema:
{
  "providers": [
    {"id":"cleanbrowsing_family","dotHostname":"..."},
    {"id":"adguard_family","dotHostname":"..."},
    {"id":"cloudflare_family","dotHostname":"..."}
  ]
}
Do not return IP addresses, policy capabilities, recommendations, or explanations.
Do not guess. If you cannot verify an endpoint from official documentation, say so in an
additional "unverified" array and do not invent a hostname. Keep the three exact provider IDs.
"""
    url = f"{API_ROOT}/{urllib.parse.quote(model, safe='/')}:generateContent"
    response = request_json(url, method="POST", payload={
        "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        "tools": [{"googleSearch": {}}],
        "generationConfig": {"temperature": 0, "maxOutputTokens": 2048},
    }, extra_headers={"x-goog-api-key": api_key})
    candidates = response.get("candidates", [])
    if not candidates:
        raise ValueError("Gemini returned no candidates")
    parts = candidates[0].get("content", {}).get("parts", [])
    text = "\n".join(part.get("text", "") for part in parts if part.get("text"))
    parsed = decode_model_json(text)
    if parsed.get("unverified"):
        raise ValueError("Gemini could not verify every provider: " + json.dumps(parsed["unverified"]))
    grounding = candidates[0].get("groundingMetadata", {})
    chunks = grounding.get("groundingChunks", [])
    grounded_urls = [
        chunk.get("web", {}).get("uri")
        for chunk in chunks
        if chunk.get("web", {}).get("uri")
    ]
    return parsed, {"groundingUrls": grounded_urls, "searchQueries": grounding.get("webSearchQueries", [])}


def validate_hostname(provider_id: str, hostname: str) -> str:
    host = hostname.strip().lower().rstrip(".")
    suffix = REQUIRED[provider_id]["suffix"]
    if len(host) > 253 or not host.endswith("." + suffix):
        raise ValueError(f"{provider_id}: hostname is outside the approved provider domain")
    labels = host.split(".")
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) or len(label) > 63
           for label in labels):
        raise ValueError(f"{provider_id}: hostname syntax is invalid")
    return host


def recv_exact(sock: ssl.SSLSocket, length: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < length:
        chunk = sock.recv(length - len(chunks))
        if not chunk:
            raise ConnectionError("DoT peer closed the TLS connection early")
        chunks.extend(chunk)
    return bytes(chunks)


def encode_dns_query(query_id: int) -> bytes:
    packet = struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
    for label in "www.google.com".split("."):
        encoded = label.encode("ascii")
        packet += bytes([len(encoded)]) + encoded
    return packet + b"\0" + struct.pack("!HH", 1, 1)


def verify_dot(hostname: str) -> None:
    addresses = socket.getaddrinfo(hostname, 853, type=socket.SOCK_STREAM)
    errors = []
    context = ssl.create_default_context()
    for family, socktype, proto, _, address in addresses:
        raw = socket.socket(family, socktype, proto)
        raw.settimeout(8)
        try:
            raw.connect(address)
            with context.wrap_socket(raw, server_hostname=hostname) as tls:
                query_id = secrets.randbelow(65536)
                query = encode_dns_query(query_id)
                tls.sendall(struct.pack("!H", len(query)) + query)
                response_length = struct.unpack("!H", recv_exact(tls, 2))[0]
                if response_length < 12:
                    raise ValueError("DoT response is shorter than a DNS header")
                response = recv_exact(tls, response_length)
                response_id, flags, _, answers, _, _ = struct.unpack("!HHHHHH", response[:12])
                if response_id != query_id or not (flags & 0x8000):
                    raise ValueError("DoT response ID/QR flag is invalid")
                if flags & 0x000F:
                    raise ValueError(f"DoT DNS returned RCODE {flags & 0x000F}")
                if answers < 1:
                    raise ValueError("DoT response contains no A answers")
                return
        except Exception as exc:
            errors.append(str(exc))
        finally:
            try:
                raw.close()
            except Exception:
                pass
    raise RuntimeError(f"DoT TLS/DNS validation failed for {hostname}: {'; '.join(errors[-3:])}")


def build_directory(api_key: str) -> dict:
    errors = []
    for model in list_candidate_models(api_key):
        try:
            answer, grounding = ask_gemini(api_key, model)
            items = answer.get("providers")
            if not isinstance(items, list) or len(items) != len(REQUIRED):
                raise ValueError("Gemini returned the wrong provider count")
            by_id = {}
            for item in items:
                provider_id = item.get("id")
                if provider_id not in REQUIRED or provider_id in by_id:
                    raise ValueError(f"Unknown or duplicate provider ID: {provider_id}")
                by_id[provider_id] = validate_hostname(provider_id, item.get("dotHostname", ""))
            if set(by_id) != set(REQUIRED):
                raise ValueError("Gemini omitted a required DNS provider")

            published_providers = []
            for provider_id in REQUIRED:
                sources = sorted({
                    url for url in grounding["groundingUrls"]
                    if official_domain(provider_id, url)
                })
                if not sources:
                    raise ValueError(f"No Gemini Google Search grounding source from official domain for {provider_id}")
                verify_dot(by_id[provider_id])
                published_providers.append({
                    "id": provider_id,
                    "dotHostname": by_id[provider_id],
                    "sources": sources,
                })
            now = dt.datetime.now(dt.timezone.utc)
            return {
                "schemaVersion": 1,
                "generatedAtEpochMs": int(now.timestamp() * 1000),
                "generatedAtUtc": now.isoformat().replace("+00:00", "Z"),
                "model": model,
                "providers": published_providers,
            }
        except Exception as exc:
            errors.append(f"{model}: {exc}")
    raise RuntimeError("No Gemini model produced a fully verified directory. " + " | ".join(errors))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("GEMINI_API_KEY repository Actions secret is not configured")
    directory = build_directory(api_key)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(directory, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "model": directory["model"],
        "providers": directory["providers"],
        "generatedAtUtc": directory["generatedAtUtc"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"::error::{exc}", file=sys.stderr)
        sys.exit(1)
