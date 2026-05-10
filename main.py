from __future__ import annotations

import base64
import json
import os
import random
import re
import string
import struct
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

import nacl.public
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from curl_cffi import requests as curl_requests

INSTAGRAM_URL = "https://www.instagram.com"
INSTAGRAM_APP_ID = "936619743392459"
ASBD_ID = "359341"

GRAPHQL_FORM_DOC_ID = "25761199393541178"

HS_FALLBACK = "20558.HYP:instagram_web_pkg.2.1...0"
DYN_FALLBACK = (
    "7xeUmwlEnwn8K2Wmh0no6u5U4e0yoW3q32360CEbo1nEhw2nVE4W0qa0FE2awt81s8hwnU6a3a1YwBgao6C0Mo2swlo5q4U2zxe2GewGw9a361qw8Xwn8e87q0oa2-azo7u3u2C2O0Lo6-3u2WE5B0bK1Iwqo5p0qZ6goK10xKi2K7E5y2-0-8K9x60ma1Xw6Dw"
)
CSR_FALLBACK = (
    "hGk9ha8wP3R_ex2tRiOlv958WqblTi4PubXK-O2aKi8iAAx4WlQ-cnhKCyj_OEHVmIB4Ptp5AJGoOjDmi9r9Kt47ylyImy2m68myVRAm5Ul-UzV-44vBwXDAm8g8EK2C9xuh0xx6nzuajyQu6V42OWxOu2p1aEgVEa9FV8kBwDwFwt80My1nVk00mda0hC3yii093a0mGcwiGK0fkA80sO0T609Kw1EObw_waN0a-5okzjG0buyoKp0sS0s60GoGlN2xd1rc3Knla1Hgy8wwhQ8wAotw3XE1uHw0xqw09a-"
)
HSDP_FALLBACK = "go7In1Q1cqhkv-88VuuoRiIjf6Cy8jx9eeF0dq0wo7e4CkxVS2ud7GdpEhwIEU2Aw0D6w0FBw3Q-0rW08Aw1A20ZE"
HBLP_FALLBACK = "05UKqawdu1XBweu11xO3e221cyEe87e1SxK0BUeU7a3u361xw4Uw2bo5W0aEw5tw1kW0_ZU0Ha4o1386C0ZUbE1481QU16o12E1HE1NE3Own8dEhw4Nwfq0nS"
SJSP_FALLBACK = "go7In1Q1cqhkv-88VuuoSyIAAYqq8wCjzE3qw861Px9B8utwDzhWzmq4obPwai"

TLS_FINGERPRINTS = [
    "chrome131",
    "chrome124",
    "chrome120",
    "chrome116",
    "edge101",
    "safari180",
    "firefox135",
]

REQUEST_TIMEOUT = 30


@dataclass
class PageState:
    lsd: str
    jazoest: str
    rollout_hash: str
    hsi: str
    spin_r: str
    spin_b: str
    spin_t: str
    web_session_id: str
    dyn: str
    csr: str
    hsdp: str
    hblp: str
    sjsp: str
    hs: str
    csrftoken: str | None = None
    mid: str | None = None


def _build_web_session_id() -> str:
    alphabet = string.ascii_lowercase + string.digits
    seg = lambda n: "".join(random.choice(alphabet) for _ in range(n))
    return f"{seg(6)}:{seg(6)}:{seg(6)}"


def _compute_jazoest(lsd: str) -> str:
    if not lsd:
        return "22265"
    return "2" + str(sum(ord(c) for c in lsd))


def _extract_page_state(html: str) -> PageState:
    lsd_m = re.search(r'"LSD",\[\],\{"token":"([^"]+)"', html)
    lsd = lsd_m.group(1) if lsd_m else ""

    rh_m = re.search(r'"rollout_hash":"(\d+)"', html)
    rollout = rh_m.group(1) if rh_m else ""

    hsi_m = re.search(r'"hsi":"(\d+)"', html)
    hsi = hsi_m.group(1) if hsi_m else ""

    jazoest = _compute_jazoest(lsd)

    spin_r = re.search(r'"__spin_r":(\d+)', html)
    spin_b = re.search(r'"__spin_b":"([^"]+)"', html)
    spin_t = re.search(r'"__spin_t":(\d+)', html)

    return PageState(
        lsd=lsd,
        jazoest=jazoest,
        rollout_hash=rollout,
        hsi=hsi,
        spin_r=spin_r.group(1) if spin_r else rollout,
        spin_b=spin_b.group(1) if spin_b else "trunk",
        spin_t=spin_t.group(1) if spin_t else str(int(time.time())),
        web_session_id=_build_web_session_id(),
        dyn=DYN_FALLBACK,
        csr=CSR_FALLBACK,
        hsdp=HSDP_FALLBACK,
        hblp=HBLP_FALLBACK,
        sjsp=SJSP_FALLBACK,
        hs=HS_FALLBACK,
    )


_thread_state = threading.local()


def _next_req_id() -> str:
    n = int(getattr(_thread_state, "counter", 0)) + 1
    _thread_state.counter = n
    s = ""
    while n > 0:
        n, r = divmod(n - 1, 26)
        s = chr(ord("a") + r) + s
    return s or "a"


def _major_version(impersonate: str) -> str | None:
    for prefix in ("chrome", "edge", "chromium", "firefox", "safari"):
        if impersonate.lower().startswith(prefix):
            rest = impersonate.lower()[len(prefix):]
            return rest if rest.isdigit() else None
    return None


def _sec_ch_ua_header(impersonate: str) -> str | None:
    version = _major_version(impersonate)
    if not version:
        return None
    s = impersonate.lower()
    if s.startswith("edge"):
        return f'"Microsoft Edge";v="{version}", "Chromium";v="{version}", "Not_A Brand";v="99"'
    if s.startswith(("chrome", "chromium")):
        try:
            major = int(version)
        except ValueError:
            major = 131
        not_brand = "8" if major < 100 else "99"
        return (
            f'"Chromium";v="{version}", "Google Chrome";v="{version}", '
            f'"Not_A Brand";v="{not_brand}"'
        )
    return None


def _document_headers(impersonate: str, fetch_site: str, referer: str | None) -> dict[str, str]:
    headers: dict[str, str] = {"Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7"}
    if referer:
        headers["Referer"] = referer
    headers.update({
        "Accept": (
            "text/html,application/xhtml+xml,application/xml;q=0.9,"
            "image/avif,image/webp,image/apng,*/*;q=0.8,"
            "application/signed-exchange;v=b3;q=0.7"
        ),
        "Upgrade-Insecure-Requests": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": fetch_site,
        "Sec-Fetch-User": "?1",
    })
    sec = _sec_ch_ua_header(impersonate)
    if sec:
        headers.update({
            "Sec-Ch-Ua": sec,
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Windows"',
        })
    return headers


def _graphql_headers(impersonate: str, state: PageState) -> dict[str, str]:
    headers: dict[str, str] = {
        "Accept": "*/*",
        "Accept-Language": "pt-BR,pt;q=0.9,en-US;q=0.8,en;q=0.7",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "Referer": f"{INSTAGRAM_URL}/accounts/emailsignup/?next=",
        "X-Requested-With": "XMLHttpRequest",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": INSTAGRAM_URL,
        "X-Asbd-Id": ASBD_ID,
        "X-Fb-Friendly-Name": "CAARegistrationFormDesktopQuery",
        "X-Fb-Lsd": state.lsd,
        "X-Ig-App-Id": INSTAGRAM_APP_ID,
        "X-Csrftoken": state.csrftoken or "",
        "X-Ig-Www-Claim": "0",
    }
    sec = _sec_ch_ua_header(impersonate)
    if sec:
        headers.update({
            "Sec-Ch-Ua": sec,
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Windows"',
        })
    return headers


def _graphql_body(state: PageState, variables: dict[str, Any]) -> str:
    payload = {
        "av": "0",
        "__d": "www",
        "__user": "0",
        "__a": "1",
        "__req": _next_req_id(),
        "__hs": state.hs,
        "dpr": "1",
        "__ccg": "GOOD",
        "__rev": state.rollout_hash,
        "__s": state.web_session_id,
        "__hsi": state.hsi,
        "__dyn": state.dyn,
        "__csr": state.csr,
        "__hsdp": state.hsdp,
        "__hblp": state.hblp,
        "__sjsp": state.sjsp,
        "__comet_req": "7",
        "lsd": state.lsd,
        "jazoest": state.jazoest,
        "__spin_r": state.spin_r,
        "__spin_b": state.spin_b,
        "__spin_t": state.spin_t,
        "__crn": "comet.igweb.PolarisCAAIGRegistrationHomepageRoute",
        "qpl_active_flow_ids": "175125627,516759801",
        "fb_api_caller_class": "RelayModern",
        "fb_api_req_friendly_name": "CAARegistrationFormDesktopQuery",
        "server_timestamps": "true",
        "variables": json.dumps(variables, separators=(",", ":")),
        "doc_id": GRAPHQL_FORM_DOC_ID,
        "fb_api_analytics_tags": json.dumps(
            ["qpl_active_flow_ids=175125627,516759801"], separators=(",", ":")
        ),
    }
    return urlencode(payload)


def encrypt_password(
    password: str,
    public_key_hex: str,
    key_id: int | str,
    version: int = 10,
) -> str:
    timestamp = int(time.time())
    aes_key = os.urandom(32)
    iv = bytes([0] * 12)
    aesgcm = AESGCM(aes_key)
    aad = str(timestamp).encode("utf-8")
    ciphertext_with_tag = aesgcm.encrypt(iv, password.encode("utf-8"), aad)
    tag = ciphertext_with_tag[-16:]
    ciphertext = ciphertext_with_tag[:-16]
    pub_key_bytes = bytes.fromhex(public_key_hex)
    sealed_box = nacl.public.SealedBox(nacl.public.PublicKey(pub_key_bytes))
    encrypted_aes_key = sealed_box.encrypt(aes_key)
    kid = int(key_id)
    payload = (
        b"\x01"
        + bytes([kid])
        + struct.pack("<h", len(encrypted_aes_key))
        + encrypted_aes_key
        + tag
        + ciphertext
    )
    encoded = base64.b64encode(payload).decode("utf-8")
    return f"#PWD_BROWSER:{version}:{timestamp}:{encoded}"


def _fetch_instagram_keys(impersonate: str) -> tuple[str, int]:
    session = curl_requests.Session(impersonate=impersonate)
    signup_url = f"{INSTAGRAM_URL}/accounts/emailsignup/?next="

    h0 = _document_headers(impersonate, "none", None)
    session.get(INSTAGRAM_URL + "/", headers=h0, timeout=REQUEST_TIMEOUT)

    h1 = _document_headers(impersonate, "same-origin", INSTAGRAM_URL + "/")
    resp = session.get(signup_url, headers=h1, timeout=REQUEST_TIMEOUT)
    resp.raise_for_status()

    state = _extract_page_state(resp.text)
    state.csrftoken = session.cookies.get("csrftoken")
    state.mid = session.cookies.get("mid")

    if not state.lsd or not state.rollout_hash:
        raise RuntimeError("Failed to extract LSD/rollout_hash from Instagram page.")

    body = _graphql_body(state, {"args": {}, "ig_age_data": None, "scale": 1})
    gql_headers = _graphql_headers(impersonate, state)

    resp_gql = session.post(
        f"{INSTAGRAM_URL}/api/graphql",
        headers=gql_headers,
        data=body,
        timeout=REQUEST_TIMEOUT,
    )

    text = resp_gql.text
    if text.startswith("for (;;);"):
        text = text[9:]
    data = json.loads(text)

    errors = data.get("errors")
    if errors:
        raise RuntimeError(f"GraphQL errors while fetching keys: {errors}")

    enc_block = (data.get("data") or {}).get("caa_password_encryption_data") or {}
    enc_data = enc_block.get("encryption_data") or {}
    public_key = enc_data.get("public_key")
    key_id = enc_data.get("key_id")

    if not public_key or key_id is None:
        raise RuntimeError(
            "Response missing caa_password_encryption_data. "
            "The Instagram endpoint may have changed."
        )

    return str(public_key), int(key_id)


def get_encrypted_password(password: str) -> str:
    fingerprints = list(TLS_FINGERPRINTS)
    random.shuffle(fingerprints)

    last_error: Exception | None = None
    for fp in fingerprints:
        try:
            public_key, key_id = _fetch_instagram_keys(fp)
            return encrypt_password(password, public_key, key_id)
        except Exception as exc:
            last_error = exc
            continue

    raise RuntimeError(
        f"No TLS fingerprint could fetch Instagram keys. Last error: {last_error}"
    )


if __name__ == "__main__":
    raw_password = input("Enter the password to encrypt: ").strip()
    if not raw_password:
        print("Password cannot be empty.")
    else:
        print("Fetching encryption keys from Instagram...")
        encrypted = get_encrypted_password(raw_password)
        print(f"\nEncrypted password:\n{encrypted}")
