from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid
from collections import deque
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pc_address
import tracker_lists
from ai_reviewer import DomainAIReviewer
from routing_history import RoutingHistory
from domain_classifier import DomainClassificationEngine, SafeHTTPSStudy
from domain_verdicts import is_block_safe, verdict_for
from dns_engine import (
    DEFAULT_FALLBACK_UPSTREAM,
    DEFAULT_PRIMARY_UPSTREAM,
    MAX_DNS_MESSAGE,
    MAX_UDP_MESSAGE,
    DNSCache,
    Resolver,
    error_response,
    normalize_domain,
    question_details,
)
from phone_auto import PhoneAutoProtection
from program_inventory import ProgramInventory
from defender_bridge import DefenderBridge
from mail_watch import MailWatch
import mail_images
import mail_links
import mail_threats
from temp_cleanup import TempCleanup
import detached_start
import tray_icon
from pc_protection import PCProtection
from capability_monitor import CapabilityMonitor
import capability_audio
from privacy_control import PrivacyControlStore, analyze_syslog
from features import Features, Switch
from settings import Settings
import hidden_window
import paths


APP_ROOT = paths.APP_ROOT
WEB_ROOT = APP_ROOT / "web"
DATA_ROOT = paths.DATA_ROOT
POLICY_PATH = DATA_ROOT / "policy.json"
APPS_PATH = DATA_ROOT / "apps.json"
ACTIVITY_PATH = DATA_ROOT / "dns-activity.ndjson"
ATTRIBUTION_PATH = DATA_ROOT / "app-attribution.ndjson"
PRIVACY_CONTROLS_PATH = DATA_ROOT / "privacy-controls.json"
CLASSIFICATIONS_PATH = DATA_ROOT / "domain-classifications.json"
CONNECTION_REMINDER_PATH = DATA_ROOT / "connection-reminder-state.json"
CONNECTION_NOTIFICATION_SCRIPT = APP_ROOT / "Show-Privacy-Protector-Notification.ps1"
CAPTURES_ROOT = DATA_ROOT / "captures" / "privacy-sessions"
PC_ROOT = DATA_ROOT / "pc"
PC_POLICY_PATH = PC_ROOT / "policy.json"
PC_SETUP_SCRIPT = APP_ROOT / "scripts" / "Enable-PC-Protection.ps1"
PC_RESTORE_SCRIPT = APP_ROOT / "scripts" / "Disable-PC-Protection.ps1"
CAPABILITY_HISTORY_SETUP = APP_ROOT / "scripts" / "Enable-Capability-History.ps1"
CAPABILITY_HISTORY_RESTORE = APP_ROOT / "scripts" / "Disable-Capability-History.ps1"
ALLOWED_ACTIONS = {"allow", "monitor", "block"}
DEFAULT_UPSTREAM = DEFAULT_PRIMARY_UPSTREAM
CONNECTION_REMINDER_SECONDS = 300
# After pairing: phone silence for half an hour usually means it moved to another network at home.
CONNECTION_LOST_SECONDS = 1800
NOTIFICATION_STATES = {"connected", "disconnected", "reconnect", "address-changed"}
KNOWN_PROCESS_NAMES = {
    "com.alinma.retail.mobile.v4": "alinma_bank_app",
    "com.t2.availohader": "Availo",
    "com.openai.chat": "ChatGPT",
    "com.google.chrome.ios": "Chrome",
}
KNOWN_APP_DOMAINS = {
    "com.alinma.retail.mobile.v4": {
        "smart.alinma.com",
        "alinma.api.dataroid.com",
        "cdn-alinma.dataroid.com",
        "rum.alinma.com",
    },
}
APP_PRIVACY_ENDPOINTS = {
    "com.alinma.retail.mobile.v4": {
        "smart.alinma.com": "Device status check and GIBMobileSDK",
        "alinma.api.dataroid.com": "Dataroid usage analytics and events",
        "cdn-alinma.dataroid.com": "Dataroid service initialization",
        "rum.alinma.com": "Dynatrace metrics and diagnostics",
    },
}
SYSTEM_PROTECTION_DOMAINS = {
    "com.alinma.retail.mobile.v4": ["smart.alinma.com"],
}

# App-purpose context is separate from DNS policy. These entries describe what
# the user intentionally installed the app to do; they never create allow or
# block rules. First-party health hosts are capped at green per the user's
# decision, while unrelated advertising/analytics providers keep their
# independent domain classification.
APP_PURPOSE_PROFILES = {
    "com.apple.health": {
        "purposeDisplayName": "Apple Health",
        "purposeKind": "optional_health_reader",
        "purposeRisk": "green",
        "purposeLabel": "Optional health app",
        "purposeReason": "Reading Apple Health data is expected from the app's functionality and with user consent.",
        "expectedDomainSuffixes": ["health.apple.com"],
    },
    "com.huawei.global.health": {
        "purposeDisplayName": "HUAWEI Health",
        "purposeKind": "optional_health_reader",
        "purposeRisk": "green",
        "purposeLabel": "Optional health app",
        "purposeReason": "Reading sleep, steps, heart rate, and sports data is a core part of HUAWEI Health.",
        "expectedDomainSuffixes": [
            "dbankcloud.com", "dbankcloud.cn", "dbankcloud.asia", "dbankcloud.eu",
            "hicloud.com", "dbankcdn.com",
        ],
    },
    "kookybread.me": {
        "purposeDisplayName": "ME",
        "purposeKind": "optional_health_reader",
        "purposeRisk": "green",
        "purposeLabel": "Optional health app",
        "purposeReason": "Analyzing and displaying health and fitness data is the stated purpose of the ME app.",
        "expectedDomainSuffixes": ["mehealthapp.cn", "aptabase.com"],
    },
    "com.iaugus.health": {
        "purposeDisplayName": "Valens",
        "purposeKind": "optional_health_reader",
        "purposeRisk": "green",
        "purposeLabel": "Optional health app",
        "purposeReason": "Valens displays HealthKit data locally, and its health access is expected from its functionality.",
        "expectedDomainSuffixes": ["iaugus.com"],
    },
    "com.lean.tetamn": {
        "purposeDisplayName": "Sehhaty",
        "purposeKind": "government_health_service",
        "purposeRisk": "red",
        "purposeLabel": "Sensitive government health service",
        "purposeReason": "Sehhaty is a government appointment and health record service, and remains flagged red per user assessment.",
        "expectedDomainSuffixes": [],
    },
}

# Conservative, exact hostnames observed on the paired iPhone.  These endpoints
# are used for advertising, analytics, attribution, crash telemetry, or device
# environment reporting.  Exact matching deliberately avoids blocking the
# provider's login, API, media, or notification hosts.
BALANCED_PRIVACY_DOMAINS = {
    "alinma.api.dataroid.com": ("Dataroid Analytics — Alinma", "User experience measurement"),
    "cdn-alinma.dataroid.com": ("Dataroid Initialization — Alinma", "Analytics service files"),
    "ad.doubleclick.net": ("Google Ads", "Ads and conversion tracking"),
    "googleads.g.doubleclick.net": ("Google Ads Measurement", "Ads and conversion tracking"),
    "aax-eu.amazon-adsystem.com": ("Amazon Ads", "Ads and interest tracking"),
    "analytics.tiktok.com": ("TikTok Analytics", "Usage analytics"),
    "analytics-ipv6.tiktokw.us": ("TikTok Analytics", "Usage analytics"),
    "analytics.twitter.com": ("X Analytics", "Usage analytics"),
    "c.clarity.ms": ("Microsoft Clarity", "User experience recording and analysis"),
    "e.clarity.ms": ("Microsoft Clarity", "User experience recording and analysis"),
    "www.clarity.ms": ("Microsoft Clarity", "User experience recording and analysis"),
    "dpm.demdex.net": ("Adobe Audience Manager", "Audience tracking and profiles"),
    "gslb-2.demdex.net": ("Adobe Audience Manager", "Audience tracking and profiles"),
    "analytics.adjust.com": ("Adjust", "App install measurement and attribution"),
    "api.rudderstack.com": ("RudderStack", "Usage event analytics"),
    "in.appcenter.ms": ("Microsoft App Center", "App analytics and crashes"),
    "crashlyticsreports-pa.googleapis.com": ("Firebase Crashlytics", "Crash reports and diagnostics"),
    "firebaselogging-pa.googleapis.com": ("Firebase Logging", "Remote logs and analytics"),
    "app-measurement.com": ("Firebase Measurement", "App measurement and analytics"),
    "app-analytics-services.com": ("App Analytics", "Usage analytics"),
    "analytics-prod.tf.ff.avast.com": ("Norton Analytics", "Security usage analytics"),
    "analytics.avcdn.net": ("Norton Analytics", "Security usage analytics"),
    "ca.iadsdk.apple.com": ("Apple Ads", "Measurement and personalized ads"),
    "iadsdk.apple.com": ("Apple Ads", "Measurement and personalized ads"),
}


class PolicyStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.data: dict[str, Any] = {}
        self.load()

    def load(self) -> None:
        with self.lock:
            if self.path.exists():
                with self.path.open("r", encoding="utf-8") as handle:
                    data = json.load(handle)
            else:
                # First run: an empty policy, written on the first change.
                data = {"version": 1, "domains": {}}
            domains = data.setdefault("domains", {})
            normalized: dict[str, Any] = {}
            for domain, settings in domains.items():
                clean = normalize_domain(domain)
                if not clean or not isinstance(settings, dict):
                    continue
                action = settings.get("action", "monitor")
                if action not in ALLOWED_ACTIONS:
                    action = "monitor"
                normalized[clean] = {
                    "action": action,
                    "label": settings.get("label", clean),
                    "note": settings.get("note", ""),
                    "source": settings.get("source", "manual"),
                }
            data["domains"] = normalized
            self.data = data

    def save(self) -> None:
        with self.lock:
            temp = self.path.with_suffix(".tmp")
            with temp.open("w", encoding="utf-8", newline="\n") as handle:
                json.dump(self.data, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            os.replace(temp, self.path)

    def action_for(self, domain: str) -> str:
        with self.lock:
            entry = self.data.get("domains", {}).get(normalize_domain(domain))
            return entry.get("action", "monitor") if entry else "monitor"

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return json.loads(json.dumps(self.data, ensure_ascii=False))

    def update(
        self,
        domain: str,
        action: str,
        label: str | None = None,
        note: str | None = None,
        source: str | None = None,
    ) -> dict[str, Any]:
        clean = normalize_domain(domain)
        if not clean or "." not in clean:
            raise ValueError("Invalid domain name")
        if action not in ALLOWED_ACTIONS:
            raise ValueError("Invalid action")
        with self.lock:
            domains = self.data.setdefault("domains", {})
            entry = domains.setdefault(
                clean,
                {
                    "label": clean,
                    "note": "Added from the interface",
                    "source": source or "manual",
                },
            )
            entry["action"] = action
            entry["source"] = source or "manual"
            if label is not None:
                entry["label"] = str(label).strip()[:120] or clean
            if note is not None:
                entry["note"] = str(note).strip()[:300]
            self.save()
            return json.loads(json.dumps(entry, ensure_ascii=False))

    def activate_balanced_protection(self) -> dict[str, Any]:
        """Add missing exact telemetry rules without overwriting user choices."""
        with self.lock:
            domains = self.data.setdefault("domains", {})
            added = 0
            for domain, (label, note) in BALANCED_PRIVACY_DOMAINS.items():
                clean = normalize_domain(domain)
                if clean in domains:
                    continue
                # Never block an operational path regardless of its verdict: blocking it
                # breaks the app for the user without stopping the actual collector.
                verdict = verdict_for(clean) or {}
                if not is_block_safe(clean, str(verdict.get("category") or "")):
                    continue
                domains[clean] = {
                    "action": "block",
                    "label": label,
                    "note": note,
                    "source": "balanced",
                }
                added += 1
            balanced = {
                "enabled": True,
                "exactRules": len(BALANCED_PRIVACY_DOMAINS),
                "permissionDefaults": {
                    "location": "deny",
                    "motion": "deny",
                    "tracking": "deny",
                },
            }
            metadata_changed = (
                self.data.get("mode") != "balanced"
                or self.data.get("balancedProtection") != balanced
            )
            self.data["mode"] = "balanced"
            self.data["balancedProtection"] = balanced
            if added or metadata_changed:
                self.save()
            return {"added": added, **self.data["balancedProtection"]}

    def delete(self, domain: str) -> bool:
        clean = normalize_domain(domain)
        with self.lock:
            domains = self.data.setdefault("domains", {})
            if clean not in domains:
                return False
            del domains[clean]
            self.save()
            return True
class AppProfileStore:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self.data: dict[str, Any] = {"version": 2, "apps": [], "detectedApps": []}
        self.load()

    @staticmethod
    def _clean_profile(profile: dict[str, Any]) -> dict[str, Any]:
        bundle_id = str(profile.get("bundleID") or "").strip()[:180]
        known_domains = KNOWN_APP_DOMAINS.get(bundle_id.lower(), set())
        return {
            "id": str(profile.get("id") or uuid.uuid4()),
            "name": str(profile.get("name") or "").strip()[:80],
            "bundleID": bundle_id,
            "processName": str(
                profile.get("processName")
                or KNOWN_PROCESS_NAMES.get(bundle_id.lower(), "")
            ).strip()[:120],
            "confirmedDomains": sorted(
                {
                    normalize_domain(str(value))
                    for value in profile.get("confirmedDomains", [])
                    if normalize_domain(str(value))
                }
            ),
            "observedDomains": sorted(
                {
                    normalize_domain(str(value))
                    for value in profile.get("observedDomains", [])
                    if normalize_domain(str(value))
                }
                | known_domains
            ),
            "createdAt": str(
                profile.get("createdAt")
                or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
            ),
        }

    @staticmethod
    def _clean_detected(app: dict[str, Any]) -> dict[str, Any]:
        bundle_id = str(app.get("bundleID") or "").strip()[:180]
        raw_sources = app.get("sources")
        if not isinstance(raw_sources, list):
            raw_sources = [app.get("source") or "report"]
        return {
            "bundleID": bundle_id,
            "name": str(app.get("name") or bundle_id).strip()[:80],
            "processName": str(
                app.get("processName")
                or KNOWN_PROCESS_NAMES.get(bundle_id.lower(), "")
            ).strip()[:120],
            "domains": sorted(
                {
                    normalize_domain(str(value))
                    for value in app.get("domains", [])[:2000]
                    if normalize_domain(str(value))
                }
            ),
            "lastSeen": str(
                app.get("lastSeen")
                or datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
            ),
            "sources": sorted(
                {
                    str(value).strip().lower()
                    for value in raw_sources
                    if str(value).strip().lower() in {"report", "device"}
                }
                or {"report"}
            ),
        }

    def load(self) -> None:
        with self.lock:
            if self.path.exists():
                with self.path.open("r", encoding="utf-8") as handle:
                    raw = json.load(handle)
            else:
                raw = {"version": 1, "apps": []}
            profiles = []
            seen_ids = set()
            for item in raw.get("apps", []):
                clean = self._clean_profile(item)
                if not clean["name"] or clean["id"] in seen_ids:
                    continue
                seen_ids.add(clean["id"])
                profiles.append(clean)
            detected = []
            seen_bundles = set()
            for item in raw.get("detectedApps", []):
                clean = self._clean_detected(item)
                bundle_key = clean["bundleID"].lower()
                if not bundle_key or bundle_key in seen_bundles:
                    continue
                seen_bundles.add(bundle_key)
                detected.append(clean)
            detected_by_bundle = {
                item["bundleID"].lower(): item for item in detected
            }
            for profile in profiles:
                detected_app = detected_by_bundle.get(profile["bundleID"].lower())
                if detected_app:
                    profile["confirmedDomains"] = sorted(
                        set(profile["confirmedDomains"])
                        | set(detected_app.get("domains", []))
                    )
            self.data = {
                "version": 2,
                "apps": profiles,
                "detectedApps": detected,
            }
            self.save()

    def save(self) -> None:
        with self.lock:
            temp = self.path.with_suffix(".tmp")
            with temp.open("w", encoding="utf-8", newline="\n") as handle:
                json.dump(self.data, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            os.replace(temp, self.path)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            snapshot = json.loads(json.dumps(self.data, ensure_ascii=False))
        for collection in (snapshot.get("apps", []), snapshot.get("detectedApps", [])):
            for item in collection:
                purpose = APP_PURPOSE_PROFILES.get(
                    str(item.get("bundleID") or "").lower()
                )
                if purpose:
                    item.update(json.loads(json.dumps(purpose, ensure_ascii=False)))
        return snapshot

    def add(
        self, name: str, bundle_id: str = "", process_name: str = ""
    ) -> dict[str, Any]:
        clean_name = str(name).strip()[:80]
        clean_bundle = str(bundle_id).strip()[:180]
        if not clean_name:
            raise ValueError("App name is required")
        with self.lock:
            detected_match = next(
                (
                    item
                    for item in self.data.get("detectedApps", [])
                    if clean_bundle
                    and str(item.get("bundleID", "")).lower() == clean_bundle.lower()
                ),
                None,
            )
            if clean_bundle:
                for item in self.data["apps"]:
                    if item.get("bundleID", "").lower() == clean_bundle.lower():
                        raise ValueError("App ID already added")
            profile = self._clean_profile(
                {
                    "id": str(uuid.uuid4()),
                    "name": clean_name,
                    "bundleID": clean_bundle,
                    "processName": str(
                        process_name
                        or (detected_match or {}).get("processName", "")
                        or KNOWN_PROCESS_NAMES.get(clean_bundle.lower(), "")
                    ).strip()[:120],
                    "confirmedDomains": (detected_match or {}).get("domains", []),
                    "observedDomains": [],
                }
            )
            self.data["apps"].append(profile)
            self.save()
            return json.loads(json.dumps(profile, ensure_ascii=False))

    def delete(self, profile_id: str) -> bool:
        with self.lock:
            before = len(self.data["apps"])
            self.data["apps"] = [
                item for item in self.data["apps"] if item.get("id") != profile_id
            ]
            changed = len(self.data["apps"]) != before
            if changed:
                self.save()
            return changed

    def get(self, profile_id: str) -> dict[str, Any] | None:
        with self.lock:
            for item in self.data["apps"]:
                if item.get("id") == profile_id:
                    return json.loads(json.dumps(item, ensure_ascii=False))
        return None

    def get_by_bundle(self, bundle_id: str) -> dict[str, Any] | None:
        clean_bundle = str(bundle_id).strip().lower()
        with self.lock:
            for item in self.data["apps"]:
                if str(item.get("bundleID", "")).lower() == clean_bundle:
                    return json.loads(json.dumps(item, ensure_ascii=False))
        return None

    def resolve_process(self, process_name: str) -> dict[str, Any] | None:
        """Resolve exact iOS packet/syslog process metadata to one installed app."""
        clean = str(process_name or "").strip().lower()
        if not clean:
            return None

        def normalized(value: Any) -> str:
            return re.sub(r"[^a-z0-9]+", "", str(value or "").lower())

        with self.lock:
            candidates = list(self.data.get("detectedApps", [])) + list(
                self.data.get("apps", [])
            )
            exact = [
                item
                for item in candidates
                if str(item.get("processName", "")).strip().lower() == clean
            ]
            if len(exact) == 1:
                return json.loads(json.dumps(exact[0], ensure_ascii=False))

            compact = normalized(clean)
            inferred = []
            for item in candidates:
                bundle_tail = str(item.get("bundleID", "")).rsplit(".", 1)[-1]
                values = {
                    normalized(item.get("name", "")),
                    normalized(bundle_tail),
                }
                values.discard("")
                if compact in values:
                    inferred.append(item)
            unique = {
                str(item.get("bundleID", "")).lower(): item for item in inferred
            }
            if len(unique) == 1:
                return json.loads(
                    json.dumps(next(iter(unique.values())), ensure_ascii=False)
                )
        return None

    def add_domains(
        self, profile_id: str, domains: list[str], source: str
    ) -> dict[str, Any]:
        if source not in {"confirmed", "observed"}:
            raise ValueError("Invalid domain source")
        field = "confirmedDomains" if source == "confirmed" else "observedDomains"
        clean_domains = {
            normalize_domain(str(value))
            for value in domains[:2000]
            if normalize_domain(str(value))
        }
        with self.lock:
            for item in self.data["apps"]:
                if item.get("id") == profile_id:
                    item[field] = sorted(set(item.get(field, [])) | clean_domains)
                    self.save()
                    return json.loads(json.dumps(item, ensure_ascii=False))
        raise ValueError("App not found")

    def sync_detected(self, apps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The device's app list is the reference: new apps are added and apps removed from the phone are dropped.
        Built-in Apple apps do not appear in the user app list, so their absence does not remove them."""
        installed = {str(app.get("bundleID") or "").lower() for app in apps if isinstance(app, dict)}
        if not installed:
            return []
        self.merge_detected(apps)
        with self.lock:
            current = {str(item.get("bundleID", "")).lower() for item in self.data.get("detectedApps", [])}
            return self.prune_detected({key for key in current if key not in installed and not key.startswith("com.apple.")})

    def prune_detected(self, bundle_ids: set[str]) -> list[dict[str, Any]]:
        """Deletes specific apps known to have been removed from the mobile device."""
        with self.lock:
            kept, gone = [], []
            for item in self.data.get("detectedApps", []):
                (gone if str(item.get("bundleID", "")).lower() in bundle_ids else kept).append(item)
            if gone:
                self.data["detectedApps"] = kept
                self.save()
            return json.loads(json.dumps(gone, ensure_ascii=False))

    def merge_detected(self, apps: list[dict[str, Any]]) -> list[dict[str, Any]]:
        with self.lock:
            indexed = {
                str(item.get("bundleID", "")).lower(): item
                for item in self.data.get("detectedApps", [])
            }
            for raw in apps[:500]:
                if not isinstance(raw, dict):
                    continue
                clean = self._clean_detected(raw)
                key = clean["bundleID"].lower()
                if not key:
                    continue
                current = indexed.get(key)
                if current:
                    current["domains"] = sorted(
                        set(current.get("domains", [])) | set(clean["domains"])
                    )
                    if clean["name"] and clean["name"] != clean["bundleID"]:
                        current["name"] = clean["name"]
                    if clean["processName"]:
                        current["processName"] = clean["processName"]
                    current["lastSeen"] = clean["lastSeen"]
                    current["sources"] = sorted(
                        set(current.get("sources", [])) | set(clean["sources"])
                    )
                else:
                    self.data.setdefault("detectedApps", []).append(clean)
                    indexed[key] = clean
            self.data["detectedApps"].sort(
                key=lambda item: (str(item.get("name", "")).lower(), item["bundleID"])
            )
            self.save()
            return json.loads(
                json.dumps(self.data["detectedApps"], ensure_ascii=False)
            )


def scan_paired_iphone_apps() -> dict[str, Any]:
    tool = _mobiledevice_tool()
    if not tool:
        return {
            "ok": False,
            "code": "tool_missing",
            "error": "The local iPhone connector must be installed first.",
        }

    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    interpreter = tool.parent / "python.exe"
    if not interpreter.exists():
        interpreter = Path(sys.executable)

    def run(arguments: list[str]) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(interpreter), str(APP_ROOT / "tools" / "list_ios_apps.py"), *arguments],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=45,
            creationflags=creation_flags, startupinfo=hidden_window.startupinfo(),
            check=False,
            cwd=str(APP_ROOT),
            env={**os.environ, "PYTHONUTF8": "1"},
        )

    try:
        # USB first if connected, then the network with every pair record until the iPhone accepts.
        result = run(["--usb"])
        if result.returncode != 0:
            records = _pair_record_paths()
            if not records:
                raise ValueError("iPhone pair record is not available")
            host = _discover_iphone_host(tool)
            for pair_record in records:
                result = run(["--host", host, "--pair-record", str(pair_record)])
                if result.returncode == 0:
                    global _WORKING_PAIR_RECORD
                    _WORKING_PAIR_RECORD = pair_record.name
                    break
    except (OSError, subprocess.TimeoutExpired, ValueError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "code": "device_unavailable",
            "error": f"Could not read the connected iPhone: {exc}",
        }

    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip().splitlines()
        return {
            "ok": False,
            "code": "device_unavailable",
            "error": (
                "No paired iPhone was found. Connect it with a cable, unlock the screen, "
                "then choose \"Trust This Computer\"."
            ),
            "detail": detail[-1][:300] if detail else "",
        }

    output = result.stdout.strip()
    try:
        payload = json.loads(output)
    except json.JSONDecodeError:
        starts = [position for position in (output.find("{"), output.find("[")) if position >= 0]
        if not starts:
            return {
                "ok": False,
                "code": "invalid_output",
                "error": "The iPhone is connected, but its app list could not be read.",
            }
        try:
            payload = json.loads(output[min(starts) :])
        except json.JSONDecodeError:
            return {
                "ok": False,
                "code": "invalid_output",
                "error": "The iPhone is connected, but its app list could not be read.",
            }

    apps = []
    for metadata in payload[:2000] if isinstance(payload, list) else []:
        if not isinstance(metadata, dict):
            continue
        bundle_id = str(metadata.get("bundleID") or "").strip()
        if not bundle_id:
            continue
        name = str(metadata.get("name") or bundle_id).strip()
        process_name = str(metadata.get("processName") or "").strip()
        apps.append(
            {
                "bundleID": bundle_id,
                "name": name,
                "processName": process_name,
                "domains": [],
                "source": "device",
            }
        )
    return {"ok": True, "apps": apps, "count": len(apps)}
class ActivityLog:
    def __init__(
        self,
        limit: int = 10000,
        path: Path | None = None,
        rotation_bytes: int = 20 * 1024 * 1024,
    ):
        self.items: deque[dict[str, Any]] = deque(maxlen=limit)
        self.lock = threading.Lock()
        self.path = path
        self.rotation_bytes = max(1, int(rotation_bytes))
        self.sequence = 0
        self.counts = {"monitored": 0, "allowed": 0, "blocked": 0, "error": 0}
        self.corrupt_lines = 0
        self.rotation_count = 0
        self._load()

    def _load(self) -> None:
        if not self.path or not self.path.exists():
            return
        try:
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        for line_number, line in enumerate(lines[-self.items.maxlen :], start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if not isinstance(item, dict):
                    raise ValueError("Activity row is not an object")
                self.sequence = max(self.sequence, int(item.get("id", 0)), line_number)
                self.items.appendleft(item)
                action = str(item.get("action", ""))
                if action in self.counts:
                    self.counts[action] += 1
            except (ValueError, TypeError, json.JSONDecodeError):
                self.corrupt_lines += 1

    def add(self, **item: Any) -> None:
        item.setdefault(
            "time",
            datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        )
        with self.lock:
            self.sequence += 1
            item["id"] = self.sequence
            self.items.appendleft(item)
            action = str(item.get("action", ""))
            if action in self.counts:
                self.counts[action] += 1
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if self.path.exists() and self.path.stat().st_size > self.rotation_bytes:
                    rotated = self.path.with_suffix(".previous.ndjson")
                    os.replace(self.path, rotated)
                    self.rotation_count += 1
                with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(json.dumps(item, ensure_ascii=False) + "\n")
                    handle.flush()

    def snapshot(
        self, limit: int = 80, after_id: int | None = None
    ) -> list[dict[str, Any]]:
        with self.lock:
            if after_id is not None:
                ordered = reversed(self.items)
                return [
                    item for item in ordered if int(item.get("id", 0)) > after_id
                ][:limit]
            return list(self.items)[:limit]

    def summary(self) -> dict[str, Any]:
        with self.lock:
            return {
                "lastEventId": self.sequence,
                "storedEvents": len(self.items),
                "counts": dict(self.counts),
                "corruptLines": self.corrupt_lines,
                "rotations": self.rotation_count,
            }

    def domain_stats(self) -> dict[str, dict[str, Any]]:
        """Return durable per-domain observation and block timing for the UI."""
        with self.lock:
            stats: dict[str, dict[str, Any]] = {}
            for item in self.items:
                domain = normalize_domain(str(item.get("domain", "")))
                if not domain:
                    continue
                entry = stats.setdefault(
                    domain,
                    {
                        "observedCount": 0,
                        "blockedCount": 0,
                        "lastObservedAt": "",
                        "lastBlockedAt": "",
                        "lastAction": "",
                    },
                )
                entry["observedCount"] += 1
                action = str(item.get("action", ""))
                observed_at = str(item.get("time", ""))
                # ActivityLog keeps the newest event first, so the first value
                # encountered is the latest persisted value for that domain.
                if not entry["lastObservedAt"]:
                    entry["lastObservedAt"] = observed_at
                    entry["lastAction"] = action
                if action == "blocked":
                    entry["blockedCount"] += 1
                    if not entry["lastBlockedAt"]:
                        entry["lastBlockedAt"] = observed_at
            return stats

    def clear(self) -> dict[str, Any]:
        with self.lock:
            removed = len(self.items)
            self.items.clear()
            self.counts = {"monitored": 0, "allowed": 0, "blocked": 0, "error": 0}
            self.corrupt_lines = 0
            if self.path:
                candidates = [self.path, self.path.with_suffix(".previous.ndjson")]
                for candidate in candidates:
                    try:
                        candidate.unlink(missing_ok=True)
                    except OSError:
                        pass
            return {"removed": removed, "lastEventId": self.sequence}


class AppAttributionLog:
    """Persistent evidence linking a DNS domain to an iOS process."""

    def __init__(self, path: Path, limit: int = 10000):
        self.path = path
        self.items: deque[dict[str, Any]] = deque(maxlen=limit)
        self.lock = threading.RLock()
        self.sequence = 0
        self.last_signatures: dict[tuple[str, ...], float] = {}
        self._load()

    @staticmethod
    def _signature(event: dict[str, Any]) -> tuple[str, ...]:
        return (
            str(event.get("type") or ""),
            normalize_domain(str(event.get("domain") or "")),
            str(event.get("processName") or "").strip().lower(),
            str(event.get("bundleID") or "").strip().lower(),
        )

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            lines = self.path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return
        for line in lines[-self.items.maxlen :]:
            try:
                item = json.loads(line)
                if not isinstance(item, dict) or item.get("type") != "appDomain":
                    continue
                self.sequence = max(self.sequence, int(item.get("id", 0)))
                self.items.appendleft(item)
                observed_at = str(item.get("observedAt") or "")
                try:
                    event_time = datetime.fromisoformat(
                        observed_at.replace("Z", "+00:00")
                    ).timestamp()
                except ValueError:
                    event_time = 0.0
                if event_time:
                    signature = self._signature(item)
                    self.last_signatures[signature] = max(
                        event_time,
                        self.last_signatures.get(signature, 0.0),
                    )
            except (ValueError, TypeError, json.JSONDecodeError):
                continue

    def add(self, event: dict[str, Any]) -> dict[str, Any] | None:
        kind = str(event.get("type") or "")
        if kind != "appDomain":
            return None
        domain = normalize_domain(str(event.get("domain") or ""))
        process_name = str(event.get("processName") or "").strip()[:120]
        if not domain:
            return None
        observed_at = str(event.get("observedAt") or "").strip()
        if not observed_at:
            observed_at = datetime.now(timezone.utc).astimezone().isoformat(
                timespec="seconds"
            )
        try:
            event_time = datetime.fromisoformat(observed_at.replace("Z", "+00:00")).timestamp()
        except ValueError:
            event_time = time.time()
            observed_at = datetime.now(timezone.utc).astimezone().isoformat(
                timespec="seconds"
            )
        signature = self._signature(
            {
                **event,
                "type": kind,
                "domain": domain,
                "processName": process_name,
            }
        )
        with self.lock:
            previous = self.last_signatures.get(signature, 0.0)
            if abs(event_time - previous) < 1.0:
                return None
            self.last_signatures[signature] = event_time
            self.sequence += 1
            clean = {
                "id": self.sequence,
                "type": kind,
                "observedAt": observed_at,
                "domain": domain,
                "qtypeName": str(event.get("qtypeName") or "")[:16],
                "transport": str(event.get("transport") or "")[:16],
                "processName": process_name,
                "pid": max(0, int(event.get("pid") or 0)),
                "bundleID": str(event.get("bundleID") or "").strip()[:180],
                "appName": str(event.get("appName") or "").strip()[:80],
                "source": str(event.get("source") or "local-evidence").strip()[:40],
                "confidence": str(event.get("confidence") or "evidence").strip()[:40],
            }
            self.items.appendleft(clean)
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(clean, ensure_ascii=False) + "\n")
            return json.loads(json.dumps(clean, ensure_ascii=False))

    def snapshot(self, limit: int = 2000) -> list[dict[str, Any]]:
        with self.lock:
            return list(self.items)[: max(1, min(int(limit), 5000))]

    def summary(self) -> dict[str, Any]:
        with self.lock:
            exact_apps = {
                str(item.get("bundleID") or item.get("processName") or "")
                for item in self.items
                if item.get("type") == "appDomain"
                and (item.get("bundleID") or item.get("processName"))
            }
            return {
                "events": len(self.items),
                "lastEventId": self.sequence,
                "attributedApps": len(exact_apps),
            }


class UDPDNSHandler(socketserver.BaseRequestHandler):
    resolver: Resolver

    def handle(self) -> None:
        packet, connection = self.request
        if not packet or len(packet) > MAX_UDP_MESSAGE:
            answer = error_response(packet, 1)
        else:
            answer = self.resolver.resolve(packet, self.client_address[0], "udp")
        connection.sendto(answer, self.client_address)


class TCPDNSHandler(socketserver.BaseRequestHandler):
    resolver: Resolver

    @staticmethod
    def _read_exact(connection: Any, size: int) -> bytes:
        chunks = bytearray()
        while len(chunks) < size:
            chunk = connection.recv(size - len(chunks))
            if not chunk:
                break
            chunks.extend(chunk)
        return bytes(chunks)

    def handle(self) -> None:
        length_raw = self._read_exact(self.request, 2)
        if len(length_raw) != 2:
            return
        packet_size = struct.unpack("!H", length_raw)[0]
        if packet_size < 12 or packet_size > MAX_DNS_MESSAGE:
            return
        packet = self._read_exact(self.request, packet_size)
        if len(packet) != packet_size:
            return
        answer = self.resolver.resolve(packet, self.client_address[0], "tcp")
        self.request.sendall(struct.pack("!H", len(answer)) + answer)


class ThreadingUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = False
    daemon_threads = True
    request_queue_size = 128


class ThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 128


def _mobiledevice_tool() -> Path | None:
    candidate = APP_ROOT / ".venv" / "Scripts" / "pymobiledevice3.exe"
    if candidate.exists():
        return candidate
    found = shutil.which("pymobiledevice3")
    return Path(found) if found else None


def _pair_record_paths() -> list[Path]:
    """All pairing records, newest first: the device may hold a record for another iPhone that is
    not connected, so choosing only the newest read an unpaired iPhone."""
    folder = Path(os.environ.get("PROGRAMDATA", r"C:\ProgramData")) / "Apple" / "Lockdown"
    records = [
        path
        for path in folder.glob("*.plist")
        if path.name.lower() != "systemconfiguration.plist"
    ]
    # The record that last succeeded goes first, so monitoring and the developer-mode check hit the
    # connected iPhone itself.
    return sorted(records, key=lambda path: (path.name != _WORKING_PAIR_RECORD, -path.stat().st_mtime))


_WORKING_PAIR_RECORD = ""


def _pair_record_path() -> Path | None:
    records = _pair_record_paths()
    return records[0] if records else None


def _discover_iphone_host(tool: Path) -> str:
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    result = subprocess.run(
        [str(tool), "--no-color", "bonjour", "mobdev2"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
        creationflags=creation_flags, startupinfo=hidden_window.startupinfo(),
        check=False,
        env={**os.environ, "PYTHONUTF8": "1"},
    )
    output = (result.stdout or "").strip()
    start = output.find("[")
    end = output.rfind("]")
    if start < 0 or end < start:
        raise ValueError("The paired iPhone did not appear on the local network")
    devices = json.loads(output[start : end + 1])
    for device in devices:
        host = str(device.get("ip") or device.get("Identifier") or "").strip()
        if host:
            return host
    raise ValueError("Could not determine the paired iPhone's address")
def check_iphone_developer_mode() -> dict[str, Any]:
    """Read Developer Mode from the paired iPhone without changing it."""
    tool = _mobiledevice_tool()
    pair_record = _pair_record_path()
    if not tool or not pair_record:
        return {
            "ok": False,
            "code": "connector_unavailable",
            "error": "The iPhone connector or pairing record is not available",
        }

    try:
        host = _discover_iphone_host(tool)
    except (OSError, subprocess.TimeoutExpired, ValueError, json.JSONDecodeError) as exc:
        return {
            "ok": False,
            "code": "device_unavailable",
            "error": str(exc) or "The paired iPhone did not appear on the local network",
        }

    interpreter = tool.parent / "python.exe"
    if not interpreter.exists():
        interpreter = Path(sys.executable)
    helper = APP_ROOT / "tools" / "check_ios_developer_mode.py"
    creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        result = subprocess.run(
            [
                str(interpreter),
                str(helper),
                "--host",
                host,
                "--pair-record",
                str(pair_record),
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            creationflags=creation_flags, startupinfo=hidden_window.startupinfo(),
            check=False,
            cwd=str(APP_ROOT),
            env={**os.environ, "PYTHONUTF8": "1"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ok": False,
            "code": "device_unavailable",
            "error": f"Could not check the developer mode: {exc}",
        }

    output = (result.stdout or "").strip()
    try:
        payload = json.loads(output.splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        payload = {
            "ok": False,
            "code": "invalid_output",
            "error": "The iPhone is reachable, but its developer mode state could not be read",
        }
    if not isinstance(payload, dict):
        payload = {
            "ok": False,
            "code": "invalid_output",
            "error": "The iPhone is reachable, but its developer mode state could not be read",
        }
    if not payload.get("ok") and not payload.get("error"):
        detail = (result.stderr or "").strip().splitlines()
        payload["error"] = detail[-1][:300] if detail else "Could not read the iPhone"
    return payload


def link_phone_domains(profiles: dict[str, Any], classified: dict[str, Any], pc_domains: set[str]) -> dict[str, Any]:
    """A domain the engine saw from the phone that no app's Apple report mentions, and that doesn't
    appear in Planet, has its red marker removed. It is attributed
    to an app if its base domain appeared in only one app's report, or if the app's context names it.
    What the PC also sees is not attributed, since it may come from the PC. It is shown in
    inferredDomains, separate from domains, so it doesn't mix with what Apple's report stated."""
    from pc_protection import _base_domain

    apps = profiles.get("detectedApps") or []
    known = {domain for app in apps for domain in app.get("domains") or []}
    owners: dict[str, set[int]] = {}
    keys: dict[str, int] = {}
    for index, app in enumerate(apps):
        for domain in app.get("domains") or []:
            owners.setdefault(_base_domain(domain), set()).add(index)
        for key in (app.get("bundleID"), app.get("name")):
            if key:
                keys[str(key).replace("‎", "").lower()] = index
    linked: dict[int, list[str]] = {}
    for domain, entry in classified.items():
        if domain in known or domain in pc_domains:
            continue
        names = (str(c).replace("‎", "").lower() for c in entry.get("appContexts") or [])
        contexts = {keys[name] for name in names if name in keys}
        site = owners.get(_base_domain(domain)) or set()
        for index in contexts or (site if len(site) == 1 else ()):
            linked.setdefault(index, []).append(domain)
    for index, domains in linked.items():
        apps[index]["inferredDomains"] = sorted(domains)
    return profiles
def sync_system_protection(
    policy: PolicyStore,
    bundle_id: str,
    app_name: str,
    mode: str,
) -> list[dict[str, Any]]:
    clean_bundle = str(bundle_id).strip().lower()
    clean_mode = str(mode).strip().lower()
    if clean_mode not in {"monitor", "block"}:
        clean_mode = "monitor"
    domains = SYSTEM_PROTECTION_DOMAINS.get(clean_bundle, [])
    if clean_mode == "block" and not domains:
        raise ValueError(
            "The system-state check reception domain has not been defined yet for this app"
        )
    rules = []
    for domain in domains:
        action = "block" if clean_mode == "block" else "monitor"
        entry = policy.update(
            domain,
            action,
            label=f"System state protection — {app_name}",
            note=(
                "Blocking GIBMobileSDK data transmission and device environment checks"
                if action == "block"
                else "Monitoring device environment check data transmission without blocking"
            ),
        )
        rules.append({"domain": domain, "action": action, "entry": entry})
    return rules


def enforce_privacy_containment(
    policy: PolicyStore,
    bundle_id: str,
    app_name: str,
    control: dict[str, Any],
    candidate_domains: list[str] | None = None,
) -> dict[str, Any]:
    desired = control.get("desired", {})
    evaluation = control.get("evaluation", {})
    violations = sorted(
        key
        for key, item in evaluation.items()
        if item.get("verdict") == "violation"
    )
    requested_automatic = desired.get("containment", "monitor") == "auto_block"
    result = {
        "enabled": False,
        "mode": "manual",
        "automaticRequested": requested_automatic,
        "triggered": False,
        "evidenceDetected": bool(violations),
        "violations": violations,
        "blockedDomains": [],
        "allowedExceptions": [],
        "recommendedDomains": [],
        "limitedToNetwork": True,
    }
    if not violations:
        return result
    endpoints = dict(APP_PRIVACY_ENDPOINTS.get(str(bundle_id).lower(), {}))
    for domain in candidate_domains or []:
        clean = normalize_domain(str(domain))
        if clean in BALANCED_PRIVACY_DOMAINS:
            endpoints.setdefault(clean, BALANCED_PRIVACY_DOMAINS[clean][1])
    result["recommendedDomains"] = sorted(endpoints)
    current_rules = policy.snapshot().get("domains", {})
    for domain in endpoints:
        current = current_rules.get(domain, {})
        if current.get("action") in {"allow", "monitor"}:
            result["allowedExceptions"].append(domain)
        elif current.get("action") == "block":
            result["blockedDomains"].append(domain)
    return result


def apply_stored_containment(
    policy: PolicyStore,
    controls: PrivacyControlStore,
    profiles: AppProfileStore,
) -> list[dict[str, Any]]:
    # DNS enforcement is intentionally manual. Stored evidence may recommend
    # endpoints, but startup must never recreate or alter policy rules.
    return []


class PrivacyCaptureManager:
    def __init__(self, controls: PrivacyControlStore):
        self.controls = controls
        self.lock = threading.RLock()
        self.processes: list[subprocess.Popen[str]] = []
        self.stderr_handles: list[Any] = []
        self.session: dict[str, Any] | None = None

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            active = any(process.poll() is None for process in self.processes)
            if self.session is None:
                return {"active": False}
            return {
                **json.loads(json.dumps(self.session, ensure_ascii=False)),
                "active": active,
            }

    def start(self, profile: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if any(process.poll() is None for process in self.processes):
                raise ValueError("A permission monitoring session is already running")
            bundle_id = str(profile.get("bundleID") or "").strip()
            process_name = str(
                profile.get("processName")
                or KNOWN_PROCESS_NAMES.get(bundle_id.lower(), "")
            ).strip()
            if not bundle_id:
                raise ValueError("Add the app's Bundle ID before monitoring its permissions")
            if not process_name:
                raise ValueError(
                    "The app's process name is unknown. Re-read the apps from the iPhone over USB once."
                )
            tool = _mobiledevice_tool()
            pair_record = _pair_record_path()
            if not tool or not pair_record:
                raise ValueError("The iPhone connector or pairing record is not available")
            host = _discover_iphone_host(tool)
            interpreter = tool.parent / "python.exe"
            if not interpreter.exists():
                interpreter = Path(sys.executable)

            timestamp = datetime.now().strftime("%Y%m%d-%H%M%S")
            slug = re.sub(r"[^a-zA-Z0-9._-]+", "-", bundle_id).strip("-")[:80]
            session_dir = CAPTURES_ROOT / f"{timestamp}-{slug}"
            session_dir.mkdir(parents=True, exist_ok=True)
            log_path = session_dir / "syslog.txt"
            system_log_path = session_dir / "system-syslog.txt"
            helper = str(APP_ROOT / "tools" / "capture_ios_process_syslog_network.py")
            common = [
                str(interpreter),
                helper,
                "--host",
                host,
                "--pair-record",
                str(pair_record),
            ]
            commands = [
                (
                    common
                    + ["--process-name", process_name, "--out", str(log_path)],
                    session_dir / "capture-stderr.txt",
                ),
                (
                    common
                    + ["--all-processes", "--out", str(system_log_path)],
                    session_dir / "system-capture-stderr.txt",
                ),
            ]
            self.processes = []
            self.stderr_handles = []
            try:
                for command, stderr_path in commands:
                    stderr_handle = stderr_path.open("w", encoding="utf-8")
                    self.stderr_handles.append(stderr_handle)
                    self.processes.append(
                        subprocess.Popen(
                            command,
                            cwd=str(APP_ROOT),
                            stdout=subprocess.DEVNULL,
                            stderr=stderr_handle,
                            text=True,
                            encoding="utf-8",
                            errors="replace",
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), startupinfo=hidden_window.startupinfo(),
                            env={**os.environ, "PYTHONUTF8": "1"},
                        )
                    )
                time.sleep(1.0)
                failed = [
                    process
                    for process in self.processes
                    if process.poll() is not None
                ]
                if failed:
                    details = []
                    for handle in self.stderr_handles:
                        handle.flush()
                        handle.close()
                    for _, stderr_path in commands:
                        details.append(
                            stderr_path.read_text(
                                encoding="utf-8", errors="replace"
                            ).strip()
                        )
                    for process in self.processes:
                        if process.poll() is None:
                            process.terminate()
                            process.wait(timeout=3)
                    self.processes = []
                    self.stderr_handles = []
                    raise ValueError(
                        next((detail[-500:] for detail in details if detail), "")
                        or "Failed to start the dual iPhone capture"
                    )
            except Exception:
                for process in self.processes:
                    if process.poll() is None:
                        process.terminate()
                for handle in self.stderr_handles:
                    if not handle.closed:
                        handle.close()
                self.stderr_handles = []
                raise
            self.session = {
                "bundleID": bundle_id,
                "appName": str(profile.get("name") or bundle_id),
                "processName": process_name,
                "startedAt": datetime.now(timezone.utc).astimezone().isoformat(
                    timespec="seconds"
                ),
                "logPath": str(log_path.resolve()),
                "systemLogPath": str(system_log_path.resolve()),
            }
            (session_dir / "capture-meta.json").write_text(
                json.dumps(
                    {**self.session, "host": host},
                    ensure_ascii=False,
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )
            return self.snapshot()

    def stop(self) -> dict[str, Any]:
        with self.lock:
            if not self.processes or self.session is None:
                raise ValueError("No permission monitoring session is running")
            for process in self.processes:
                if process.poll() is None:
                    process.terminate()
            for process in self.processes:
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            for handle in self.stderr_handles:
                if not handle.closed:
                    handle.close()
            log_path = Path(self.session["logPath"])
            result = analyze_syslog(log_path)
            system_result = analyze_syslog(Path(self.session["systemLogPath"]))
            result["developerChecks"] = system_result["developerChecks"]
            if not result["groupIB"]["detected"] and system_result["groupIB"]["detected"]:
                result["groupIB"] = system_result["groupIB"]
            entry = self.controls.record_result(
                self.session["bundleID"],
                self.session["appName"],
                result,
            )
            response = {
                **self.session,
                "active": False,
                "result": result,
                "control": entry,
            }
            self.processes = []
            self.stderr_handles = []
            self.session = None
            return response
class IPhoneEvidenceMonitor:
    """Optionally collect exact app attribution for DNS packets over USB."""

    def __init__(
        self,
        profiles: AppProfileStore,
        attributions: AppAttributionLog,
        classifications: DomainClassificationEngine | None,
        *,
        enabled: bool = False,
    ):
        self.profiles = profiles
        self.attributions = attributions
        self.classifications = classifications
        self.enabled = bool(enabled)
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.processes: dict[str, subprocess.Popen[str]] = {}
        self.workers: list[threading.Thread] = []
        self.states: dict[str, dict[str, Any]] = {
            "packetAttribution": {
                "state": "paused",
                "detail": (
                    "Starting app attribution over USB"
                    if self.enabled
                    else "Disabled to avoid duplicating the domain monitoring performed by the DNS engine"
                ),
            },
        }

    def _set_state(self, kind: str, state: str, detail: str = "") -> None:
        with self.lock:
            self.states[kind] = {
                "state": state,
                "detail": str(detail).strip()[:240],
                "updatedAt": datetime.now(timezone.utc).astimezone().isoformat(
                    timespec="seconds"
                ),
            }

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "continuousEnabled": self.enabled,
                "continuousKinds": ["packetAttribution"] if self.enabled else [],
                "monitorCount": int(self.enabled),
                **json.loads(json.dumps(self.states, ensure_ascii=False)),
                "summary": self.attributions.summary(),
            }

    def start(self) -> None:
        if not self.enabled:
            return
        if self.workers:
            return
        worker = threading.Thread(
            target=self._worker_loop,
            name="iphone-packetAttribution",
            daemon=True,
        )
        self.workers.append(worker)
        worker.start()

    def shutdown(self) -> None:
        self.stop_event.set()
        with self.lock:
            processes = list(self.processes.values())
        for process in processes:
            if process.poll() is None:
                process.terminate()
        for worker in self.workers:
            worker.join(timeout=3)

    def _helper_command(self) -> list[str]:
        tool = _mobiledevice_tool()
        if not tool:
            raise ValueError("The local iPhone connector is not available")
        base_executable = Path(getattr(sys, "_base_executable", sys.executable))
        interpreter = base_executable.parent / "python.exe"
        if not interpreter.exists():
            interpreter = tool.parent / "python.exe"
        return [
            str(interpreter),
            str(APP_ROOT / "tools" / "watch_ios_dns_attribution.py"),
        ]

    def _handle_event(self, payload: dict[str, Any]) -> None:
        if payload.get("type") == "status":
            return
        process_name = str(payload.get("processName") or "").strip()
        app = self.profiles.resolve_process(process_name)
        if app:
            payload["bundleID"] = str(app.get("bundleID") or "")
            payload["appName"] = str(app.get("name") or process_name)
        elif process_name:
            payload["appName"] = process_name
            payload["confidence"] = "exact-process-unmapped"
        saved = self.attributions.add(payload)
        if not saved or not self.classifications:
            return
        self.classifications.observe(
            saved["domain"],
            qtype=saved.get("qtypeName", ""),
            transport=f"ios-{saved.get('transport', '')}".strip("-"),
            app_context=saved.get("appName", ""),
            app_bundle=saved.get("bundleID", ""),
            observed_at=saved.get("observedAt", ""),
            schedule=False,
        )

    def _worker_loop(self) -> None:
        kind = "packetAttribution"
        retry_seconds = 30
        while not self.stop_event.is_set():
            try:
                command = self._helper_command()
                process = subprocess.Popen(
                    command,
                    cwd=str(APP_ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), startupinfo=hidden_window.startupinfo(),
                    env={
                        **os.environ,
                        "PYTHONUTF8": "1",
                        "PYTHONPATH": os.pathsep.join(
                            filter(
                                None,
                                [
                                    str(APP_ROOT / ".venv" / "Lib" / "site-packages"),
                                    str(APP_ROOT / ".venv" / "Lib" / "site-packages" / "win32"),
                                    str(APP_ROOT / ".venv" / "Lib" / "site-packages" / "win32" / "lib"),
                                    str(APP_ROOT / ".venv" / "Lib" / "site-packages" / "pythonwin"),
                                    os.environ.get("PYTHONPATH", ""),
                                ],
                            )
                        ),
                    },
                )
                with self.lock:
                    self.processes[kind] = process
                self._set_state(
                    kind,
                    "connecting",
                    "Checking the USB connection and the process attribution service",
                )
                assert process.stdout is not None
                last_helper_output = ""
                for line in process.stdout:
                    if self.stop_event.is_set():
                        break
                    try:
                        payload = json.loads(line)
                    except json.JSONDecodeError:
                        last_helper_output = line.strip()[:180]
                        continue
                    if isinstance(payload, dict):
                        if payload.get("type") == "status":
                            self._set_state(
                                kind,
                                str(payload.get("state") or "listening"),
                                str(payload.get("detail") or ""),
                            )
                            continue
                        self._handle_event(payload)
                return_code = process.wait(timeout=3)
                if self.stop_event.is_set():
                    break
                self._set_state(
                    kind,
                    "waiting_for_usb",
                    "Connect the iPhone with a cable and unlock it to show exact app names",
                )
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                self._set_state(kind, "waiting_for_usb", str(exc))
            finally:
                with self.lock:
                    self.processes.pop(kind, None)
            self.stop_event.wait(retry_seconds)
def _connection_timestamp(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).astimezone().isoformat(timespec="seconds")


def _connection_epoch(value: Any) -> float | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _windows_boot_key() -> str:
    # time.monotonic() uses the Windows uptime clock.  Rounding the calculated
    # boot instant keeps the key stable across backend restarts in one boot,
    # while a new Windows boot creates a fresh reminder episode.
    boot_epoch = time.time() - time.monotonic()
    return str(int(round(boot_epoch / 60.0)))


def current_dns_address() -> str:
    """Return the current IPv4 address that another LAN device should use."""
    candidates: list[str] = []
    probe: socket.socket | None = None
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(1.0)
        probe.connect(("1.1.1.1", 53))
        candidates.append(str(probe.getsockname()[0]))
    except OSError:
        pass
    finally:
        if probe is not None:
            probe.close()

    try:
        candidates.extend(
            str(item[4][0])
            for item in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        )
    except OSError:
        pass

    for candidate in candidates:
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if address.version == 4 and not (address.is_loopback or address.is_link_local or address.is_unspecified):
            return str(address)
    return ""


def _mac_notification(dns_address: str, state: str) -> tuple[bool, str]:
    """The phone reminder as a macOS notification (Privacy Protector for Mac)."""
    if state == "connected":
        text = "Your phone is protected."
    else:
        text = f"Set your phone's Wi-Fi DNS to {dns_address} to protect it." if dns_address else "Your phone is not protected."
    script = f'display notification "{text}" with title "Privacy Protector"'
    try:
        done = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    return done.returncode == 0, (done.stderr or "").strip()[:500]


class WindowsNotificationSender:
    def __init__(self, script_path: Path = CONNECTION_NOTIFICATION_SCRIPT):
        self.script_path = script_path

    def send(self, dns_address: str, state: str = "disconnected") -> tuple[bool, str]:
        if sys.platform == "darwin":
            return _mac_notification(dns_address, state)
        if os.name != "nt":
            return False, "Windows notifications are unavailable on this platform"
        # Windows PowerShell 5.1 first: only it reaches the WinRT toast API the script uses.
        shell = shutil.which("powershell.exe") or shutil.which("pwsh.exe")
        if not shell:
            return False, "PowerShell was not found"
        if not self.script_path.exists():
            return False, "Notification script was not found"
        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            completed = subprocess.run(
                [
                    shell,
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-File",
                    str(self.script_path),
                    "-DnsAddress",
                    dns_address,
                    "-State",
                    state if state in NOTIFICATION_STATES else "disconnected",
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=25,
                creationflags=creation_flags, startupinfo=hidden_window.startupinfo(),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, str(exc)
        detail = (completed.stderr or completed.stdout or "").strip()
        return completed.returncode == 0, detail[:500]


class ConnectionReminderMonitor:
    """Remind after login until DNS traffic proves the phone is connected,
    then remind once more each time the connected phone goes silent."""

    def __init__(
        self,
        resolver: Resolver,
        state_path: Path = CONNECTION_REMINDER_PATH,
        notifier: Any | None = None,
        grace_seconds: int = CONNECTION_REMINDER_SECONDS,
        lost_seconds: int = CONNECTION_LOST_SECONDS,
        check_interval: float = 5.0,
        clock: Any = time.time,
        boot_key_provider: Any = _windows_boot_key,
        address_provider: Any = current_dns_address,
    ):
        self.resolver = resolver
        self.state_path = state_path
        self.notifier = notifier or WindowsNotificationSender()
        self.grace_seconds = max(1, int(grace_seconds))
        self.lost_seconds = max(1, int(lost_seconds))
        self.check_interval = max(0.2, float(check_interval))
        self.clock = clock
        self.boot_key_provider = boot_key_provider
        self.address_provider = address_provider
        self.lock = threading.RLock()
        self.stop_event = threading.Event()
        self.thread: threading.Thread | None = None
        self.boot_key = str(self.boot_key_provider())
        now = float(self.clock())
        self.episode_started_at = now
        self.last_seen_at = ""
        self.last_client_ip = ""
        self.notification_sent = False
        self.last_notification_at = ""
        self.last_notification_ok: bool | None = None
        self.last_notification_error = ""
        self.connection_notification_sent = False
        self.last_connection_notification_at = ""
        self.last_connection_notification_ok: bool | None = None
        self.last_connection_notification_error = ""
        self.reconnect_notification_sent = False
        self.last_reconnect_notification_at = ""
        self.last_reconnect_notification_ok: bool | None = None
        self.last_reconnect_notification_error = ""
        self.state = "waiting"
        self.loaded_same_boot = False
        self._load_same_boot_state()
        # The phone uses this PC's address as its manual DNS, so a change takes it out of protection.
        self.address_watch = pc_address.AddressWatch(
            self.state_path.with_name("pc-address.json"), self.address_provider,
            lambda address: self.notifier.send(address, "address-changed"),
        )
        self.next_address_check = 0.0

    def _load_same_boot_state(self) -> None:
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return
        if not isinstance(data, dict) or str(data.get("bootKey") or "") != self.boot_key:
            return
        self.loaded_same_boot = True
        now = float(self.clock())
        try:
            episode = float(data.get("episodeStartedEpoch", now))
        except (TypeError, ValueError):
            episode = now
        self.episode_started_at = min(max(0.0, episode), now)
        self.last_seen_at = str(data.get("lastSeenAt") or "")
        self.last_client_ip = str(data.get("lastClientIp") or "")
        self.notification_sent = bool(data.get("notificationSent"))
        self.last_notification_at = str(data.get("lastNotificationAt") or "")
        result = data.get("lastNotificationOk")
        self.last_notification_ok = result if isinstance(result, bool) else None
        self.last_notification_error = str(data.get("lastNotificationError") or "")[:500]
        self.connection_notification_sent = bool(data.get("connectionNotificationSent"))
        self.last_connection_notification_at = str(
            data.get("lastConnectionNotificationAt") or ""
        )
        connection_result = data.get("lastConnectionNotificationOk")
        self.last_connection_notification_ok = (
            connection_result if isinstance(connection_result, bool) else None
        )
        self.last_connection_notification_error = str(
            data.get("lastConnectionNotificationError") or ""
        )[:500]
        self.reconnect_notification_sent = bool(data.get("reconnectNotificationSent"))
        self.last_reconnect_notification_at = str(data.get("lastReconnectNotificationAt") or "")
        reconnect_result = data.get("lastReconnectNotificationOk")
        self.last_reconnect_notification_ok = (
            reconnect_result if isinstance(reconnect_result, bool) else None
        )
        self.last_reconnect_notification_error = str(
            data.get("lastReconnectNotificationError") or ""
        )[:500]
        self.state = str(data.get("state") or "waiting")

    def _save(self) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "bootKey": self.boot_key,
            "state": self.state,
            "graceSeconds": self.grace_seconds,
            "episodeStartedEpoch": self.episode_started_at,
            "episodeStartedAt": _connection_timestamp(self.episode_started_at),
            "lastSeenAt": self.last_seen_at,
            "lastClientIp": self.last_client_ip,
            "notificationSent": self.notification_sent,
            "lastNotificationAt": self.last_notification_at,
            "lastNotificationOk": self.last_notification_ok,
            "lastNotificationError": self.last_notification_error,
            "connectionNotificationSent": self.connection_notification_sent,
            "lastConnectionNotificationAt": self.last_connection_notification_at,
            "lastConnectionNotificationOk": self.last_connection_notification_ok,
            "lastConnectionNotificationError": self.last_connection_notification_error,
            "reconnectNotificationSent": self.reconnect_notification_sent,
            "lastReconnectNotificationAt": self.last_reconnect_notification_at,
            "lastReconnectNotificationOk": self.last_reconnect_notification_ok,
            "lastReconnectNotificationError": self.last_reconnect_notification_error,
            "updatedAt": _connection_timestamp(float(self.clock())),
        }
        temp = self.state_path.with_suffix(".tmp")
        with temp.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.replace(temp, self.state_path)

    def evaluate(self) -> dict[str, Any]:
        now = float(self.clock())
        coverage = self.resolver.coverage_snapshot(recent_seconds=self.grace_seconds)
        iphone = coverage.get("iphoneClient", {})
        observed_at = str(iphone.get("lastSeenAt") or "")
        observed_epoch = _connection_epoch(observed_at)
        observed_client = str(iphone.get("lastClient") or "")
        with self.lock:
            changed = False
            previous_state = self.state
            new_observation = False
            if observed_epoch is not None and (
                observed_at != self.last_seen_at or observed_client != self.last_client_ip
            ):
                new_observation = True
                self.last_seen_at = observed_at
                self.last_client_ip = observed_client
                self.episode_started_at = min(observed_epoch, now)
                self.notification_sent = False
                self.last_notification_ok = None
                self.last_notification_error = ""
                if previous_state == "lost":
                    # Reconnected after disconnection: new green notification, and orange is prepared for the next disconnection.
                    self.connection_notification_sent = False
                self.reconnect_notification_sent = False
                changed = True

            disconnected_for = max(0.0, now - self.episode_started_at)
            # A DNS request is positive proof that the phone is using this
            # resolver. Silence is not proof of disconnection: an attached
            # phone can legitimately make no DNS requests for many minutes.
            # Once proved, keep the connection latched for the current Windows
            # boot. A fresh boot starts a new five-minute reminder episode.
            # After the green notification, a long silence is treated as the
            # phone having moved to another Wi-Fi network (orange reminder).
            silent_for = self._silent_for(now)
            if (
                self.last_seen_at
                and self.connection_notification_sent
                and silent_for >= self.lost_seconds
            ):
                next_state = "lost"
            elif self.last_seen_at:
                next_state = "connected"
            elif disconnected_for < self.grace_seconds:
                next_state = "waiting"
            else:
                next_state = "disconnected"
            if next_state == "disconnected" and previous_state != "disconnected":
                self.connection_notification_sent = False
                self.last_connection_notification_ok = None
                self.last_connection_notification_error = ""
                changed = True
            if next_state != self.state:
                self.state = next_state
                changed = True

            if (
                self.state == "connected"
                and new_observation
                and not self.connection_notification_sent
            ):
                dns_address = str(self.address_provider() or "").strip()
                ok, error = self.notifier.send(dns_address, "connected")
                self.connection_notification_sent = True
                self.last_connection_notification_at = _connection_timestamp(now)
                self.last_connection_notification_ok = bool(ok)
                self.last_connection_notification_error = str(error or "")[:500]
                changed = True

            if self.state == "lost" and not self.reconnect_notification_sent:
                dns_address = str(self.address_provider() or "").strip()
                ok, error = self.notifier.send(dns_address, "reconnect")
                self.reconnect_notification_sent = True
                self.last_reconnect_notification_at = _connection_timestamp(now)
                self.last_reconnect_notification_ok = bool(ok)
                self.last_reconnect_notification_error = str(error or "")[:500]
                changed = True

            if self.state == "disconnected" and not self.notification_sent:
                dns_address = str(self.address_provider() or "").strip()
                ok, error = self.notifier.send(dns_address, "disconnected")
                self.notification_sent = True
                self.last_notification_at = _connection_timestamp(now)
                self.last_notification_ok = bool(ok)
                self.last_notification_error = str(error or "")[:500]
                changed = True

            if changed:
                try:
                    self._save()
                except OSError as exc:
                    logging.warning("connection reminder state was not saved: %s", exc)
            return self._snapshot_unlocked(now)

    def _silent_for(self, now: float) -> float:
        seen = _connection_epoch(self.last_seen_at)
        if seen is None:
            return 0.0
        return max(0.0, now - seen)

    def _snapshot_unlocked(self, now: float) -> dict[str, Any]:
        elapsed = max(0, round(now - self.episode_started_at))
        monitoring_complete = self.state == "connected" and self.connection_notification_sent
        remaining = 0 if monitoring_complete else max(0, self.grace_seconds - elapsed)
        return {
            "state": self.state,
            "dnsAddress": str(self.address_provider() or "").strip(),
            "pcAddress": self.address_watch.snapshot(),
            "graceSeconds": self.grace_seconds,
            "secondsUntilReminder": remaining,
            "monitoringComplete": monitoring_complete,
            "disconnectedForSeconds": elapsed if self.state == "disconnected" else 0,
            "notificationSent": self.notification_sent,
            "lastNotificationAt": self.last_notification_at,
            "lastNotificationOk": self.last_notification_ok,
            "connectionNotificationSent": self.connection_notification_sent,
            "lastConnectionNotificationAt": self.last_connection_notification_at,
            "lastConnectionNotificationOk": self.last_connection_notification_ok,
            "lastSeenAt": self.last_seen_at,
            "lastClientIp": self.last_client_ip,
            "lostSeconds": self.lost_seconds,
            "silentForSeconds": round(self._silent_for(now)) if self.last_seen_at else 0,
            "reconnectNotificationSent": self.reconnect_notification_sent,
            "lastReconnectNotificationAt": self.last_reconnect_notification_at,
            "lastReconnectNotificationOk": self.last_reconnect_notification_ok,
        }

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return self._snapshot_unlocked(float(self.clock()))

    def start(self) -> None:
        if self.thread and self.thread.is_alive():
            return
        if not self.loaded_same_boot:
            try:
                with self.lock:
                    self._save()
            except OSError as exc:
                logging.warning("connection reminder initial state was not saved: %s", exc)
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, name="dns-connection-reminder", daemon=True)
        self.thread.start()

    def _run(self) -> None:
        while not self.stop_event.is_set():
            try:
                # Monitoring continues: mobile disconnection after connection is also reminded.
                self.evaluate()
                if self.clock() >= self.next_address_check:
                    self.next_address_check = self.clock() + pc_address.CHECK_SECONDS
                    self.address_watch.check()
            except Exception as exc:  # keep the DNS backend alive if Windows notifications fail
                logging.warning("connection reminder check failed: %s", exc)
            self.stop_event.wait(self.check_interval)

    def shutdown(self) -> None:
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=max(2.0, self.check_interval + 1.0))


class AppState:
    def __init__(
        self,
        policy: PolicyStore,
        profiles: AppProfileStore,
        activity: ActivityLog,
        controls: PrivacyControlStore,
        privacy_capture: PrivacyCaptureManager,
        resolver: Resolver,
        dns_host: str,
        dns_port: int,
        classifications: DomainClassificationEngine | None = None,
        attributions: AppAttributionLog | None = None,
        evidence_monitor: IPhoneEvidenceMonitor | None = None,
        connection_reminder: ConnectionReminderMonitor | None = None,
        ai_reviewer: Any = None,
        pc: Any = None,
        pc_policy: Any = None,
        phone_auto: Any = None,
    ):
        self.policy = policy
        self.pc = pc
        self.pc_policy = pc_policy
        self.phone_auto = phone_auto
        self.profiles = profiles
        self.activity = activity
        self.controls = controls
        self.privacy_capture = privacy_capture
        self.resolver = resolver
        self.dns_host = dns_host
        self.dns_port = dns_port
        self.classifications = classifications
        self.attributions = attributions
        self.evidence_monitor = evidence_monitor
        self.connection_reminder = connection_reminder
        self.ai_reviewer = ai_reviewer
        self.started_at = time.time()
        self.settings: Any = None
        self.features: Any = None
        self.listeners: Any = None
        self.link_gate: Any = None  # mail_links.LinkGate: the /go pass for a click on a link in an e-mail

    @property
    def listening_host(self) -> str:
        if self.listeners is not None and self.listeners.host:
            return "127.0.0.1" if self.listeners.host == "0.0.0.0" else self.listeners.host
        return "127.0.0.1" if self.dns_host in ("auto", "0.0.0.0") else self.dns_host


# Every request that changes something carries this per-run token, so a web page open in the browser
# cannot drive the app (CSRF). It is created at start and served only to the dashboard's own origin.
SESSION_TOKEN = secrets.token_urlsafe(32)
TOKEN_HEADER = "X-Privacy-Protector-Token"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "[::1]", "::1"}


def _local_host(netloc: str) -> bool:
    host = str(netloc or "").strip().lower()
    if host.startswith("["):
        host = host[: host.find("]") + 1] if "]" in host else host
    else:
        host = host.split(":", 1)[0]
    return host in LOCAL_HOSTS


class DashboardHandler(SimpleHTTPRequestHandler):
    state: AppState

    def __init__(self, *args: Any, **kwargs: Any):
        super().__init__(*args, directory=str(WEB_ROOT), **kwargs)

    def log_message(self, format: str, *args: Any) -> None:
        logging.info("dashboard: " + format, *args)

    def _json(self, payload: Any, status: HTTPStatus = HTTPStatus.OK) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        self.wfile.write(body)

    def _local_request(self) -> bool:
        """The Host header names this computer. A page that rebinds its own name to 127.0.0.1 still sends
        its own name here, so it is refused before it can read anything."""
        return _local_host(self.headers.get("Host", ""))

    def _allowed_change(self) -> bool:
        """A request that changes something must come from the dashboard itself: same origin when the
        browser says where it comes from, and the session token that only the dashboard can read."""
        origin = self.headers.get("Origin")
        if origin and not _local_host(urllib.parse.urlsplit(origin).netloc):
            return False
        return hmac.compare_digest(self.headers.get(TOKEN_HEADER, ""), SESSION_TOKEN)

    def _request_path(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlparse(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query)

    def _read_json(self, maximum: int = 131072) -> dict[str, Any]:
        size = int(self.headers.get("Content-Length", "0"))
        if size <= 0 or size > maximum:
            raise ValueError("Invalid request size")
        value = json.loads(self.rfile.read(size).decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError("Invalid request format")
        return value

    def _settings_view(self) -> dict[str, Any]:
        settings = self.state.settings.snapshot() if self.state.settings is not None else {}
        features, listeners = self.state.features, self.state.listeners
        return {
            "settings": settings,
            "lastError": features.last_error if features is not None else "",
            "dns": {"host": listeners.host if listeners is not None else self.state.dns_host,
                    "port": self.state.dns_port, "error": listeners.error if listeners is not None else ""},
        }

    def _save_providers(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Saves the provider list from Settings. An empty key keeps the key already saved for that name."""
        import ai_providers

        current = ai_providers.load_config()
        keys = {str(p.get("name")): p.get("apiKey", "") for p in current.get("providers") or [] if isinstance(p, dict)}
        providers = []
        for raw in payload.get("providers") or []:
            if not isinstance(raw, dict) or not str(raw.get("name") or "").strip():
                continue
            item = {k: raw[k] for k in ("name", "kind", "baseUrl", "model", "apiKeyEnv", "roles", "enabled", "dailyLimit")
                    if k in raw}
            item["name"] = str(item["name"]).strip()[:40]
            key = str(raw.get("apiKey") or "")
            if key or keys.get(item["name"]):
                item["apiKey"] = key or keys[item["name"]]
            providers.append(item)
        enabled = bool(self.state.settings.enabled("models")) if self.state.settings is not None else bool(current.get("enabled"))
        ai_providers.save_config({"enabled": enabled, "providers": providers})
        return {"ok": True, "providers": [p.public() for p in ai_providers.configured_providers()]}

    def do_GET(self) -> None:
        if not self._local_request():
            self._json({"error": "Local requests only"}, HTTPStatus.FORBIDDEN)
            return
        path, query = self._request_path()
        if path == "/api/session":
            # Readable only by a page served from this origin: no CORS header is ever sent.
            self._json({"token": SESSION_TOKEN, "header": TOKEN_HEADER})
            return
        if path == "/api/settings":
            self._json(self._settings_view())
            return
        if path == "/api/user-exceptions":
            import user_exceptions

            self._json(user_exceptions.load())
            return
        if path == "/api/ai/providers":
            import ai_providers

            config = ai_providers.load_config()
            providers = []
            for raw in config.get("providers") or []:
                if isinstance(raw, dict):
                    item = {k: v for k, v in raw.items() if k != "apiKey"}
                    item["hasKey"] = bool(raw.get("apiKey") or raw.get("apiKeyEnv"))
                    providers.append(item)
            self._json({"enabled": bool(config.get("enabled")), "providers": providers,
                        "usage": ai_providers.usage_today()})
            return
        if path == "/":
            # "Moonlit Night" is the only painting
            self.path = "/orbit.html"
            super().do_GET()
            return
        if path == "/go":   # the pass for a click on a link in an e-mail (mail_links.py)
            target = self.state.link_gate.open((query.get("u") or [""])[0], (query.get("s") or [""])[0]) \
                if self.state.link_gate is not None else None
            if target is None:
                self._json({"error": "unknown link"}, HTTPStatus.FORBIDDEN)
                return
            self.state.resolver.cache.invalidate(mail_links.host_of(target))
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", target)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/api/health":
            self._json({"ok": True})
            return
        if path == "/api/status":
            policy = self.state.policy.snapshot()
            activity = self.state.activity.summary()
            self._json(
                {
                    "ok": True,
                    "version": paths.VERSION,
                    "dnsPort": self.state.dns_port,
                    "uptimeSeconds": round(time.time() - self.state.started_at),
                    "blockedDomains": sum(
                        1
                        for item in policy.get("domains", {}).values()
                        if item.get("action") == "block"
                    ),
                    "events": activity["storedEvents"],
                    "lastEventId": activity["lastEventId"],
                    "eventCounts": activity["counts"],
                    "corruptLogLines": activity["corruptLines"],
                    "dnsEngine": self.state.resolver.coverage_snapshot(),
                    # What the judge left undecided in his consolidated review: needs your review (ai_reviewer.session_notes).
                    "judgeNotes": len(__import__("ai_reviewer").session_notes()),
                    "connectionReminder": (
                        self.state.connection_reminder.snapshot()
                        if self.state.connection_reminder
                        else {"state": "unavailable", "dnsAddress": ""}
                    ),
                    "aiReview": (
                        self.state.classifications.ai_review_summary()
                        if self.state.classifications
                        else {"reviewed": 0, "total": 0}
                    ),
                    "classificationEngine": (
                        self.state.classifications.summary()
                        if self.state.classifications
                        else {"version": 2, "total": 0}
                    ),
                    "phoneAuto": (
                        self.state.phone_auto.snapshot() if self.state.phone_auto else {"enabled": False}
                    ),
                    "appAttribution": (
                        self.state.evidence_monitor.snapshot()
                        if self.state.evidence_monitor
                        else {"packetAttribution": {"state": "unavailable"}}
                    ),
                }
            )
            return
        if path == "/api/dns/coverage":
            self._json(self.state.resolver.coverage_snapshot())
            return
        if path == "/api/policy":
            self._json(self.state.policy.snapshot())
            return
        if path == "/api/classifications":
            if not self.state.classifications:
                self._json({"error": "V3 classification engine unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                return
            domain = str(query.get("domain", [""])[0])
            if domain:
                entry = self.state.classifications.get(domain)
                if entry:
                    self._json({"ok": True, "entry": entry})
                else:
                    self._json({"error": "Domain not found"}, HTTPStatus.NOT_FOUND)
                return
            snapshot = self.state.classifications.snapshot()
            slim_fields = (
                "risk", "riskLabel", "stage", "stageLabel", "category",
                "categoryLabel", "summary", "reason", "confidence",
                "confidenceLabel", "privacyRelevant", "deviceDataAccess",
                "developerModeCheck", "lastObservedAt", "lastSeen",
                "hits", "appContexts", "qtypes", "aiVerdict", "aiReviewedAt",
            )
            slim_domains: dict[str, Any] = {}
            for domain, entry in snapshot.get("domains", {}).items():
                if isinstance(entry, dict):
                    slim_domains[domain] = {
                        key: entry[key] for key in slim_fields if key in entry
                    }
            snapshot["domains"] = slim_domains
            self._json(snapshot)
            return
        if path in ("/api/model-ledger", "/api/model-ledger/paid", "/api/model-ledger/detail"):
            import model_ledger

            # 📋 unresolved items and summary, and 🏅 per task and model, from the end of the local log, with details on click.
            if path.endswith("/paid"):
                self._json({"source": "local", **model_ledger.paid_view()})
            elif path.endswith("/detail"):
                query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                self._json(model_ledger.detail((query.get("ref") or [""])[0], (query.get("at") or [""])[0]))
            else:
                window = model_ledger.window()
                self._json({**window, "total": len(window["rows"])})
            return
        if path == "/api/ai/status":
            if not self.state.ai_reviewer:
                self._json({"available": False, "error": "Review layer unavailable"})
                return
            self._json(
                {
                    **self.state.ai_reviewer.status(),
                    "summary": (
                        self.state.classifications.ai_review_summary()
                        if self.state.classifications
                        else {}
                    ),
                }
            )
            return
        if path == "/api/ai/block-risks":
            if not self.state.ai_reviewer:
                self._json({"items": []})
                return
            policy = self.state.policy.snapshot().get("domains", {})
            self._json({"items": self.state.ai_reviewer.block_risks(policy)})
            return
        if path == "/api/apps":
            pc_domains: set[str] = set()
            if self.state.pc is not None:
                with self.state.pc.lock:
                    pc_domains = set(self.state.pc.domains)
            self._json(link_phone_domains(
                self.state.profiles.snapshot(), self.state.classifications.snapshot().get("domains", {}), pc_domains,
            ))
            return
        if path.startswith("/api/pc/"):
            self._pc_get(path, query)
            return
        if path == "/api/privacy-controls":
            self._json(
                {
                    **self.state.controls.snapshot(),
                    "capture": self.state.privacy_capture.snapshot(),
                }
            )
            return
        if path == "/api/privacy-capture":
            self._json(self.state.privacy_capture.snapshot())
            return
        if path == "/api/developer-mode/status":
            status = check_iphone_developer_mode()
            self._json(
                status,
                HTTPStatus.OK if status.get("ok") else HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return
        if path == "/api/logs":
            try:
                limit = min(max(int(query.get("limit", ["80"])[0]), 1), 2000)
                after_raw = query.get("after", [None])[0]
                after = int(after_raw) if after_raw is not None else None
                requested = limit + 1 if after is not None else limit
                items = self.state.activity.snapshot(requested, after)
                has_more = after is not None and len(items) > limit
                items = items[:limit]
                summary = self.state.activity.summary()
                self._json(
                    {
                        "items": items,
                        "lastEventId": summary["lastEventId"],
                        "hasMore": has_more,
                        "domainStats": self.state.activity.domain_stats(),
                        "attributions": (
                            self.state.attributions.snapshot(limit=2000)
                            if self.state.attributions
                            else []
                        ),
                    }
                )
            except ValueError:
                self._json({"error": "Invalid log transactions"}, HTTPStatus.BAD_REQUEST)
            return
        super().do_GET()

    def do_POST(self) -> None:
        if not self._local_request():
            self._json({"error": "Local requests only"}, HTTPStatus.FORBIDDEN)
            return
        if not self._allowed_change():
            self._json({"error": "Missing or wrong session token"}, HTTPStatus.FORBIDDEN)
            return
        path, _ = self._request_path()
        try:
            payload = self._read_json()
            if path == "/api/settings":
                if self.state.settings is None:
                    self._json({"error": "Settings unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                self.state.settings.update(payload)
                self._json(self._settings_view())
                return
            if path == "/api/user-exceptions":
                import user_exceptions

                _, rejected = user_exceptions.apply(payload)
                self._json({"ok": True, "rejected": rejected, **user_exceptions.load()})
                return
            if path == "/api/ai/providers":
                self._json(self._save_providers(payload))
                return
            if path == "/api/restart":
                # Seamless restart: every `--restart-server` used to cut internet
                # for about eight seconds because the engine was the device's only name server. The backend starts via WMI and loads everything
                # while the frontend responds, then takes over via /api/handoff and opens the port in milliseconds.
                argv = [arg for arg in sys.argv if arg != "--handoff"] + ["--handoff"]
                self._json({"ok": detached_start.relaunch_detached(argv)})
                return
            if path == "/api/handoff":
                # Backend ready: state is saved and the frontend exits immediately, freeing its ports.
                self._json({"ok": True})
                self.wfile.flush()

                def leave() -> None:
                    for flush in (self.state.pc.flush, self.state.classifications.flush):
                        try:
                            flush()
                        except Exception as error:  # noqa: BLE001 - exit does not wait for stuck saves
                            logging.warning("handoff flush: %s", error)
                    logging.info("handoff: leaving the ports to the new engine")
                    os._exit(0)

                threading.Thread(target=leave, name="handoff", daemon=True).start()
                return
            if path.startswith("/api/pc/"):
                self._pc_post(path, payload)
                return
            if path == "/api/color-judge":
                # the judge rules on planet colors and the painting core:
                # Saved data returns immediately, and new items are queried in a separate thread
                import color_judge

                items = payload.get("items") if isinstance(payload.get("items"), list) else []
                self._json({"verdicts": color_judge.review([i for i in items[:500] if isinstance(i, dict)])})
                return
            if path == "/api/policy":
                domain = str(payload.get("domain", ""))
                action = str(payload.get("action", ""))
                entry = self.state.policy.update(domain, action)
                self.state.resolver.cache.invalidate(domain)
                if self.state.classifications:
                    self.state.classifications.observe(
                        domain,
                        decision=action,
                        label=str(entry.get("label", "")),
                        note=str(entry.get("note", "")),
                    )
                self._json({"ok": True, "entry": entry})
                return
            if path == "/api/classifications/analyze":
                if not self.state.classifications:
                    self._json({"error": "V3 classification engine unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                result = self.state.classifications.request_analysis(
                    str(payload.get("domain", "")), force=bool(payload.get("force", False))
                )
                self._json({**result, "summary": self.state.classifications.summary()})
                return
            if path == "/api/ai/review":
                if not self.state.ai_reviewer:
                    self._json({"error": "Review layer unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                reviewer = self.state.ai_reviewer
                requested = payload.get("domains")
                if isinstance(requested, str):
                    requested = [requested]
                single = str(payload.get("domain", "") or "").strip()
                if single:
                    requested = [single]
                if requested:
                    result = reviewer.review_domains(
                        requested, consensus=bool(payload.get("consensus", True))
                    )
                    self._json(
                        {
                            **result,
                            "summary": (
                                self.state.classifications.ai_review_summary()
                                if self.state.classifications
                                else {}
                            ),
                        }
                    )
                    return
                limit = max(1, min(int(payload.get("limit", 60) or 60), 5000))
                scope = str(payload.get("scope", "unreviewed") or "unreviewed")
                self._json(reviewer.start_background(limit=limit, scope=scope))
                return
            if path == "/api/ai/calibrate":
                if not self.state.ai_reviewer:
                    self._json({"error": "Review layer unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                self._json(self.state.ai_reviewer.calibrate(refresh=True))
                return
            if path == "/api/ai/stop":
                if not self.state.ai_reviewer:
                    self._json({"error": "Review layer unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                self._json(self.state.ai_reviewer.stop())
                return
            if path == "/api/dns/self-test":
                result = self.state.resolver.run_self_test(
                    self.state.listening_host, self.state.dns_port
                )
                status = HTTPStatus.OK if result.get("state") == "passed" else HTTPStatus.SERVICE_UNAVAILABLE
                self._json(result, status)
                return
            if path == "/api/apps/discovered":
                apps = payload.get("apps", [])
                if not isinstance(apps, list):
                    raise ValueError("Invalid discovered app list")
                detected = self.state.profiles.merge_detected(apps)
                # The report covers a week, so it might re-list an app removed after the last mobile scan; do not re-list known removals.
                inventory = getattr(self.state.pc, "inventory", None)
                if inventory and self.state.profiles.prune_detected(inventory.removed_phone_ids()):
                    detected = self.state.profiles.snapshot().get("detectedApps", [])
                attribution_events = payload.get("attributions", [])
                if not isinstance(attribution_events, list):
                    raise ValueError("Invalid app attribution evidence")
                saved_attributions = 0
                if self.state.attributions:
                    for event in attribution_events[:5000]:
                        if not isinstance(event, dict):
                            continue
                        saved = self.state.attributions.add(
                            {
                                **event,
                                "type": "appDomain",
                                "source": "app-privacy-report",
                                "confidence": "exact-bundle",
                            }
                        )
                        if saved:
                            saved_attributions += 1
                if self.state.classifications:
                    for app in detected:
                        for domain in app.get("domains", []):
                            self.state.classifications.observe(
                                domain,
                                app_context=str(app.get("name") or app.get("bundleID") or ""),
                                app_bundle=str(app.get("bundleID") or ""),
                                observed_at=str(app.get("lastSeen") or ""),
                            )
                self._json(
                    {
                        "ok": True,
                        "detectedApps": detected,
                        "savedAttributions": saved_attributions,
                    }
                )
                return
            if path == "/api/device/apps/scan":
                scan = scan_paired_iphone_apps()
                if not scan.get("ok"):
                    self._json(scan, HTTPStatus.SERVICE_UNAVAILABLE)
                    return
                inventory = getattr(self.state.pc, "inventory", None)
                if inventory:
                    gone = inventory.sync_phone(lambda: scan, self.state.profiles)["removed"]
                else:
                    gone = self.state.profiles.sync_detected(scan["apps"])
                detected = self.state.profiles.snapshot().get("detectedApps", [])
                self._json(
                    {
                        "ok": True,
                        "count": scan["count"],
                        "removed": gone,
                        "detectedApps": detected,
                    }
                )
                return
            if path == "/api/apps":
                profile = self.state.profiles.add(
                    str(payload.get("name", "")),
                    str(payload.get("bundleID", "")),
                    str(payload.get("processName", "")),
                )
                self._json({"ok": True, "profile": profile}, HTTPStatus.CREATED)
                return
            if path == "/api/privacy-controls":
                desired = payload.get("desired", {})
                if not isinstance(desired, dict):
                    raise ValueError("Invalid permission choices")
                bundle_id = str(payload.get("bundleID", ""))
                app_name = str(payload.get("appName", ""))
                rules = sync_system_protection(
                    self.state.policy,
                    bundle_id,
                    app_name or bundle_id,
                    str(desired.get("systemState", "monitor")),
                )
                entry = self.state.controls.update(
                    bundle_id,
                    app_name,
                    desired,
                )
                self._json({"ok": True, "control": entry, "rules": rules})
                return
            if path == "/api/privacy-capture/start":
                profile = self.state.profiles.get(str(payload.get("profileID", "")))
                if not profile:
                    raise ValueError("Application not found in the watchlist")
                session = self.state.privacy_capture.start(profile)
                self._json({"ok": True, "capture": session}, HTTPStatus.CREATED)
                return
            if path == "/api/privacy-capture/stop":
                result = self.state.privacy_capture.stop()
                profile = self.state.profiles.get_by_bundle(result["bundleID"]) or {}
                candidate_domains = sorted(
                    set(profile.get("confirmedDomains", []))
                    | set(profile.get("observedDomains", []))
                )
                containment = enforce_privacy_containment(
                    self.state.policy,
                    result["bundleID"],
                    result["appName"],
                    result["control"],
                    candidate_domains,
                )
                result["result"]["containment"] = containment
                result["control"] = self.state.controls.record_result(
                    result["bundleID"],
                    result["appName"],
                    result["result"],
                )
                result["containment"] = containment
                if self.state.classifications:
                    developer_check = bool(
                        result.get("result", {}).get("developerChecks", {}).get("detected")
                    )
                    violations = list(containment.get("violations", []) or [])
                    if violations:
                        self.state.classifications.mark_privacy_evidence(
                            list(containment.get("recommendedDomains", []) or []),
                            violations=violations,
                            developer_check=False,
                            app_context=result["appName"],
                        )
                    if developer_check:
                        self.state.classifications.mark_privacy_evidence(
                            list(SYSTEM_PROTECTION_DOMAINS.get(result["bundleID"].lower(), [])),
                            violations=[],
                            developer_check=True,
                            app_context=result["appName"],
                        )
                self._json({"ok": True, **result})
                return
            prefix = "/api/apps/"
            if path.startswith(prefix) and path.endswith("/domains"):
                profile_id = urllib.parse.unquote(path[len(prefix) : -len("/domains")]).strip("/")
                domains = payload.get("domains", [])
                if not isinstance(domains, list):
                    raise ValueError("Invalid domain list")
                profile = self.state.profiles.add_domains(
                    profile_id, domains, str(payload.get("source", "observed"))
                )
                if self.state.classifications:
                    for domain in domains:
                        self.state.classifications.observe(
                            str(domain),
                            app_context=str(profile.get("name") or profile.get("bundleID") or ""),
                            app_bundle=str(profile.get("bundleID") or ""),
                        )
                self._json({"ok": True, "profile": profile})
                return
            self._json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
        except (ValueError, json.JSONDecodeError) as exc:
            self._json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    # -- Computer Section ------------------------------------------------------
    def _pc_get(self, path: str, query: dict[str, list[str]]) -> None:
        pc = self.state.pc
        if pc is None:
            self._json({"error": "Computer section unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/pc/status":
            snapshot = pc.snapshot(limit=0)
            policy = self.state.pc_policy.snapshot().get("domains", {})
            self._json(
                {
                    "ok": True,
                    "routing": pc.routing_status(),
                    "total": snapshot["total"],
                    "counts": snapshot["counts"],
                    "review": snapshot["review"],
                    "attribution": snapshot["attribution"],
                    "blocked": sum(1 for item in policy.values() if item.get("action") == "block"),
                    "setupScript": str(PC_SETUP_SCRIPT),
                }
            )
            return
        if path == "/api/pc/inventory":
            inventory = getattr(pc, "inventory", None)
            self._json(inventory.snapshot() if inventory else {"error": "Inventory has not started yet"})
            return
        if path == "/api/pc/security":
            defender, mail = getattr(pc, "defender", None), getattr(pc, "mail", None)
            cleanup = getattr(pc, "temp_cleanup", None)
            self._json({"defender": defender.view() if defender else None, "mail": mail.view() if mail else None,
                        "tempCleanup": cleanup.view() if cleanup else None})
            return
        if path == "/api/pc/domains":
            limit = min(max(int(query.get("limit", ["800"])[0] or 800), 1), 5000)
            self._json(pc.snapshot(limit=limit))
            return
        if path in {"/api/pc/capabilities", "/api/pc/capabilities/status", "/api/pc/capabilities/timeline"}:
            monitor = getattr(pc, "capabilities", None)
            if monitor is None:
                self._json({"error": "Permission monitor unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                return
            if path == "/api/pc/capabilities/status":
                self._json(monitor.source_status())
            elif path == "/api/pc/capabilities/timeline":
                self._json(monitor.timeline(str(query.get("key", [""])[0])))
            else:
                self._json(monitor.snapshot())
            return
        self._json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def _pc_post(self, path: str, payload: dict[str, Any]) -> None:
        pc = self.state.pc
        if pc is None:
            self._json({"error": "Computer section unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
            return
        if path == "/api/pc/decision":
            result = pc.user_decision(str(payload.get("domain", "")), str(payload.get("action", "")))
            self._json({"ok": True, **result})
            return
        if path == "/api/pc/session-verdicts":
            # Your own verdicts on domains, applied without calling a model.
            # device=pc: Computer judgment and decision. device=phone: Classification judgment, then the phone blocks ports where they converge.
            from ai_reviewer import DECIDED_BY_SESSION, SESSION_REVIEWER

            device = str(payload.get("device", ""))
            rows = payload.get("verdicts")
            if device not in {"pc", "phone"} or not isinstance(rows, list):
                raise ValueError("device and verdicts are required")
            fields = ("color", "confidence", "category", "purpose", "reason", "collects", "blockSafe", "blockImpact")
            results: dict[str, str] = {}
            for row in rows[:500]:
                if not isinstance(row, dict) or row.get("color") not in {"green", "orange", "red"}:
                    continue
                domain = str(row.get("domain") or "")
                verdict = {key: row[key] for key in fields if key in row}
                verdict.setdefault("confidence", 90)
                from ai_reviewer import clear_session_note

                clear_session_note(domain)   # The session judged what the judge did not resolve
                try:
                    if device == "pc":
                        results[domain] = pc.apply_session_verdict(domain, verdict)
                    else:
                        if row.get("localCategory"):
                            self.state.classifications.set_reviewed_category(domain, str(row["localCategory"]))
                        stored = self.state.classifications.apply_ai_verdict(domain, {
                            **verdict, "agreement": DECIDED_BY_SESSION, "reviewers": [SESSION_REVIEWER],
                            "provider": "user-review", "model": "",
                        })
                        results[domain] = "stored" if stored is not None else "skipped"
                except ValueError as error:
                    results[domain] = "error: " + str(error)[:120]
            if device == "pc":
                pc.flush()
            elif self.state.phone_auto:
                results["__blocked__"] = str(self.state.phone_auto.apply_verdicts())
            tray_icon.poke(8.0)   # After saving the store: today's red indicator disappears by session judgment without waiting two minutes
            self._json({"ok": True, "results": results})
            return
        if path == "/api/pc/review":
            threading.Thread(target=pc.review_cycle, name="pc-review-now", daemon=True).start()
            self._json({"ok": True})
            return
        if path in {"/api/pc/temp-cleanup/approve", "/api/pc/temp-cleanup/preview"}:
            cleanup = getattr(pc, "temp_cleanup", None)
            if cleanup is None:
                self._json({"error": "Cleaning has not started yet"}, HTTPStatus.SERVICE_UNAVAILABLE)
            elif path.endswith("/approve"):
                self._json(cleanup.approve())
            else:
                self._json(cleanup.preview())
            return
        if path == "/api/pc/capability-permission":
            # User button only: denies permission for a specific program or restores it, and saves the previous state.
            monitor = getattr(pc, "capabilities", None)
            if monitor is None:
                self._json({"error": "Permission monitor unavailable"}, HTTPStatus.SERVICE_UNAVAILABLE)
                return
            key = str(payload.get("key", ""))
            identity = monitor.find_identity(key)
            if identity is None:
                self._json({"error": "No record for this application"}, HTTPStatus.NOT_FOUND)
                return
            capability = key.split("|", 1)[0]
            result = monitor.set_permission(capability, identity, str(payload.get("action", "")))
            self._json({"ok": True, "change": result})
            return
        if path in {"/api/pc/setup", "/api/pc/restore", "/api/pc/capability-history/setup", "/api/pc/capability-history/restore"}:
            script = {
                "/api/pc/setup": PC_SETUP_SCRIPT,
                "/api/pc/restore": PC_RESTORE_SCRIPT,
                "/api/pc/capability-history/setup": CAPABILITY_HISTORY_SETUP,
                "/api/pc/capability-history/restore": CAPABILITY_HISTORY_RESTORE,
            }[path]
            # Windows requests user approval (UAC) before any network setting change.
            command = (
                "Start-Process powershell -Verb RunAs -ArgumentList "
                f"'-NoProfile -ExecutionPolicy Bypass -File \"{script}\"'"
            )
            subprocess.Popen(
                ["powershell", "-NoProfile", "-WindowStyle", "Hidden", "-Command", command],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), startupinfo=hidden_window.startupinfo(),
            )
            self._json({"ok": True, "script": str(script)})
            return
        self._json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_DELETE(self) -> None:
        if not self._local_request():
            self._json({"error": "Local requests only"}, HTTPStatus.FORBIDDEN)
            return
        if not self._allowed_change():
            self._json({"error": "Missing or wrong session token"}, HTTPStatus.FORBIDDEN)
            return
        path, query = self._request_path()
        if path == "/api/logs":
            result = self.state.activity.clear()
            self._json({"ok": True, **result})
            return
        if path == "/api/dns/cache":
            removed = self.state.resolver.cache.clear()
            self._json({"ok": True, "removed": removed, "preserved": ["policy", "apps", "activity", "classifications"]})
            return
        if path == "/api/policy":
            domain = str(query.get("domain", [""])[0])
            if self.state.policy.delete(domain):
                self.state.resolver.cache.invalidate(domain)
                self._json({"ok": True})
            else:
                self._json({"error": "Operation not found"}, HTTPStatus.NOT_FOUND)
            return
        prefix = "/api/apps/"
        if not path.startswith(prefix):
            self._json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return
        profile_id = urllib.parse.unquote(path[len(prefix) :]).strip("/")
        if not profile_id or "/" in profile_id:
            self._json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return
        if self.state.profiles.delete(profile_id):
            self._json({"ok": True})
        else:
            self._json({"error": "App not found"}, HTTPStatus.NOT_FOUND)

    def end_headers(self) -> None:
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'",
        )
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        # Dashboard assets carry no version in their URL, so without an explicit
        # revalidation hint a browser can keep serving a stale orbit.css or
        # orbit.js after an update. JSON replies already set no-store above.
        if not any(
            line.lower().startswith(b"cache-control:")
            for line in getattr(self, "_headers_buffer", [])
        ):
            self.send_header("Cache-Control", "no-cache")
        super().end_headers()


class DashboardServer(ThreadingHTTPServer):
    """The dashboard's server without the reverse name lookup HTTPServer makes on start (socket.getfqdn), which
    waits for half a minute or more on a Mac whose network has no reverse DNS."""

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name, self.server_port = str(host), int(port)


class ThreadingUDPServer6(ThreadingUDPServer):
    address_family = socket.AF_INET6


class ThreadingTCPServer6(ThreadingTCPServer):
    address_family = socket.AF_INET6


def start_dns(resolver: Resolver, host: str, port: int) -> tuple[Any, Any]:
    UDPDNSHandler.resolver = resolver
    TCPDNSHandler.resolver = resolver
    if ":" in host:
        udp6 = ThreadingUDPServer6((host, port), UDPDNSHandler)
        try:
            tcp6 = ThreadingTCPServer6((host, int(udp6.server_address[1])), TCPDNSHandler)
        except OSError:
            udp6.server_close()
            raise
        threading.Thread(target=udp6.serve_forever, name="dns-udp6", daemon=True).start()
        threading.Thread(target=tcp6.serve_forever, name="dns-tcp6", daemon=True).start()
        return udp6, tcp6
    udp = ThreadingUDPServer((host, port), UDPDNSHandler)
    bound_port = int(udp.server_address[1])
    try:
        tcp = ThreadingTCPServer((host, bound_port), TCPDNSHandler)
    except OSError:
        udp.server_close()
        raise
    threading.Thread(target=udp.serve_forever, name="dns-udp", daemon=True).start()
    threading.Thread(target=tcp.serve_forever, name="dns-tcp", daemon=True).start()
    return udp, tcp


def take_over(web_port: int) -> None:
    """Asks the running engine to exit after the successor has loaded everything, so the internet is only interrupted for a moment."""
    import urllib.request

    try:
        base = f"http://127.0.0.1:{web_port}"
        with urllib.request.urlopen(base + "/api/session", timeout=5) as reply:
            session = json.loads(reply.read().decode("utf-8"))
        request = urllib.request.Request(base + "/api/handoff", data=b"{}", method="POST",
                                         headers={"Content-Type": "application/json",
                                                  str(session.get("header") or TOKEN_HEADER): str(session.get("token") or "")})
        urllib.request.urlopen(request, timeout=5).read()
        return
    except Exception as error:  # noqa: BLE001 - an old predecessor doesn't know about handoff, or there is none
        logging.info("handoff: running engine did not hand off (%s); stopping it", error)
    # The old predecessor is stopped the way the launcher stops it (every process whose command line is app.py in this folder), but only after the successor has loaded everything.
    script = (
        "$me = " + str(os.getpid()) + "; $path = '" + str(Path(__file__).resolve()).replace("'", "''") + "'; "
        "Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $me -and $_.CommandLine -and "
        "$_.ProcessId -ne $PID -and $_.CommandLine.Contains($path) } | "
        "ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
    )
    subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script], timeout=30,
                   creationflags=0x08000000, startupinfo=hidden_window.startupinfo(), capture_output=True)


def bind_dns(resolver: Resolver, host: str, port: int, patient: bool) -> tuple[Any, Any]:
    """The successor retries every 20 milliseconds until the port is released by the predecessor, for at most ten seconds."""
    deadline = time.monotonic() + (10.0 if patient else 0.0)
    while True:
        try:
            return start_dns(resolver, host, port)
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


class DnsListeners:
    """The DNS servers the engine answers on, moved when the phone or PC switch changes:
    the whole local network for the phone, this computer only for the PC, nothing when both are off."""

    def __init__(self, resolver: Resolver, port: int, patient: bool = False):
        self.resolver = resolver
        self.port = port
        self.patient = patient
        self.host: str | None = None
        self.servers: list[Any] = []
        self.lock = threading.Lock()
        self.error = ""

    def bind(self, host: str | None) -> None:
        with self.lock:
            if host == self.host and (self.servers or host is None):
                return
            self._close()
            self.host, self.error = host, ""
            if host is None:
                return
            try:
                self.servers += list(bind_dns(self.resolver, host, self.port, patient=self.patient))
            except OSError as exc:
                self.error = f"Could not answer DNS on {host}:{self.port}: {exc}"
                logging.warning(self.error)
                return
            if host in {"0.0.0.0", "127.0.0.1"}:
                # Windows also queries an IPv6 server, so answer on ::1 so nothing slips through.
                try:
                    self.servers += list(bind_dns(self.resolver, "::1", self.port, patient=self.patient))
                except OSError as exc6:
                    logging.warning("IPv6 loopback DNS unavailable: %s", exc6)
            self.patient = False

    def _close(self) -> None:
        for server in self.servers:
            try:
                server.shutdown()
                server.server_close()
            except OSError:
                pass
        self.servers = []

    def close(self) -> None:
        with self.lock:
            self._close()
            self.host = None


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Privacy Protector")
    parser.add_argument("--dns-host", default="auto", help="auto follows the phone and PC switches in Settings")
    parser.add_argument("--dns-port", type=int, default=53)
    parser.add_argument("--web-host", default="127.0.0.1")
    parser.add_argument("--web-port", type=int, default=8733)
    parser.add_argument("--upstream", default=DEFAULT_UPSTREAM)
    parser.add_argument("--fallback-upstream", default=DEFAULT_FALLBACK_UPSTREAM)
    parser.add_argument("--upstream-timeout", type=float, default=3.0)
    parser.add_argument("--cache-size", type=int, default=2048)
    parser.add_argument("--iphone-client-ip", default="")
    parser.add_argument(
        "--continuous-iphone-evidence",
        action="store_true",
        help="Run DNS app attribution via USB packets for extended diagnostics",
    )
    parser.add_argument(
        "--no-tray",
        action="store_true",
        help="No icon next to the clock",
    )
    parser.add_argument(
        "--handoff",
        action="store_true",
        help="A successor that takes over from a running engine: it loads everything, then asks the engine to exit and opens the ports immediately",
    )
    parser.add_argument(
        "--attached",
        action="store_true",
        help="Stay attached to whoever launched it, even if that is a proxy session (for testing in the foreground only)",
    )
    return parser.parse_args()
def main() -> None:
    args = parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # A new install has no data folder yet, and the stores below write to it as they load.
    PC_ROOT.mkdir(parents=True, exist_ok=True)
    # A child of an agent session that closes with that session: it detaches from it and exits
    # before opening any port.
    agent = "" if args.attached else detached_start.agent_ancestor()
    if agent:
        if detached_start.relaunch_detached(sys.argv):
            logging.info("started under %s: relaunched detached through WMI", agent)
            return
        logging.warning("started under %s and could not detach; it will close with it", agent)

    policy = PolicyStore(POLICY_PATH)
    profiles = AppProfileStore(APPS_PATH)
    activity = ActivityLog(path=ACTIVITY_PATH)
    attributions = AppAttributionLog(ATTRIBUTION_PATH)
    controls = PrivacyControlStore(PRIVACY_CONTROLS_PATH)
    controls.activate_balanced_defaults()
    classifications = DomainClassificationEngine(
        CLASSIFICATIONS_PATH,
        active_analysis=True,
        classification_paused=False,
        app_purpose_profiles=APP_PURPOSE_PROFILES,
    )
    classifications.bootstrap(
        policy.snapshot(),
        profiles.snapshot(),
        activity.snapshot(limit=10000),
        controls.snapshot(),
        privacy_domains_by_bundle=APP_PRIVACY_ENDPOINTS,
        developer_domains_by_bundle=SYSTEM_PROTECTION_DOMAINS,
    )
    privacy_capture = PrivacyCaptureManager(controls)
    evidence_monitor = IPhoneEvidenceMonitor(
        profiles,
        attributions,
        classifications,
        enabled=args.continuous_iphone_evidence,
    )
    resolver = Resolver(
        policy,
        activity,
        args.upstream,
        args.fallback_upstream,
        timeout=args.upstream_timeout,
        cache=DNSCache(maximum=args.cache_size),
        iphone_client_ip=args.iphone_client_ip,
        classifications=classifications,
    )
    connection_reminder = ConnectionReminderMonitor(resolver)
    ai_reviewer = DomainAIReviewer(DATA_ROOT, classifier=classifications)

    # PC section: an independent policy that does not touch the phone, with automatic blocking behind the safety gate.
    PC_ROOT.mkdir(parents=True, exist_ok=True)
    if not PC_POLICY_PATH.exists():
        PC_POLICY_PATH.write_text(
            json.dumps({"version": 1, "mode": "pc-auto", "domains": {}}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    pc_policy = PolicyStore(PC_POLICY_PATH)
    pc = PCProtection(
        PC_ROOT,
        pc_policy,
        reviewer=ai_reviewer,
        study=SafeHTTPSStudy().study,
        invalidate=resolver.cache.invalidate,
    )
    resolver.pc_protection = pc
    resolver.pc_policy = pc_policy
    # Permission monitor ("the functions"): the full Windows registry and live microphone sessions.
    capabilities = CapabilityMonitor(PC_ROOT, audio_reader_factory=capability_audio.AudioSessionReader)
    pc.capabilities = capabilities
    pc.attribution_hooks.append(capabilities.observe_attribution)
    # The phone has been automatic too since 2026-09-25: the models decide, and the safety gate prevents breaking an app.
    phone_auto = PhoneAutoProtection(
        DATA_ROOT, policy, classifications, ai_reviewer, activity,
        invalidate=resolver.cache.invalidate,
    )

    if args.handoff:
        take_over(args.web_port)
    listeners = DnsListeners(resolver, args.dns_port, patient=args.handoff)
    user_settings = Settings()
    if args.dns_host != "auto":
        # An explicit --dns-host (tests, development) listens there whatever the switches say.
        listeners.bind(args.dns_host)

    state = AppState(
        policy,
        profiles,
        activity,
        controls,
        privacy_capture,
        resolver,
        args.dns_host,
        args.dns_port,
        classifications,
        attributions,
        evidence_monitor,
        connection_reminder,
        ai_reviewer,
        pc,
        pc_policy,
        phone_auto,
    )
    DashboardHandler.state = state
    deadline = time.monotonic() + (10.0 if args.handoff else 0.0)
    while True:  # the dashboard port is released when the predecessors exit, like the names port
        try:
            dashboard = DashboardServer((args.web_host, args.web_port), DashboardHandler)
            break
        except OSError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)

    print(f"Privacy Protector: http://{args.web_host}:{args.web_port}")
    print(f"DNS port {args.dns_port} -> {args.upstream} (fallback: {args.fallback_upstream})")
    classifications.start()
    # Inventory of what remains installed: removes from the planets what was uninstalled from the PC and phone, and adds new phone apps.
    inventory = ProgramInventory(PC_ROOT)
    pc.inventory = inventory
    # Windows Defender: its state, its detections, and a scan of new downloads.
    defender = DefenderBridge(PC_ROOT)
    pc.defender = defender

    def mail_verdict(domain: str) -> str:
        if "block" in (pc_policy.action_for(domain), policy.action_for(domain)):
            return "red"
        return str((classifications.get(domain) or {}).get("risk") or "")

    def release_mail_images(hosts: list[str]) -> None:
        # A content-image host appeared in an email: the review block is lifted from it, while the user's own block stays in place.
        for host in hosts:
            if pc_policy.action_for(host) == "block" and (pc_policy.snapshot()["domains"].get(host) or {}).get("source") != "pc-user":
                pc._unblock(host, "block lifted: " + mail_images.REASON)
            if policy.action_for(host) == "block" and (policy.snapshot()["domains"].get(host) or {}).get("source") == "phone-auto":
                policy.update(host, "monitor", note=mail_images.REASON, source="phone-auto")

    mail = MailWatch(PC_ROOT, mail_verdict, badge=None if args.no_tray else tray_icon.mail_badge,
                     on_images=release_mail_images, scanner=lambda path: defender.scan_file(path, "mail-attachment"))
    # A click on a link in an e-mail is not stopped by a block, unless it is a security problem or a host you
    # blocked yourself.
    mail.links = mail_links.LinkGate(
        PC_ROOT, mail.blocked,
        lambda url: bool(mail_threats.listed_url(url) or mail_threats.listed_host(mail_links.host_of(url))),
        lambda host: (pc_policy.snapshot()["domains"].get(host) or {}).get("source") == "pc-user",
        base=f"http://127.0.0.1:{args.web_port}/go?")
    resolver.link_pass = mail.links.passing
    state.link_gate = mail.links
    pc.mail = mail
    # Cleaning temporary files: daily at 9 pm, and the first time only after you approve what it deletes.
    cleanup = TempCleanup(PC_ROOT)
    pc.temp_cleanup = cleanup
    # Each part runs only while its switch in Settings is on.
    features = Features(
        user_settings,
        dns=listeners.bind if args.dns_host == "auto" else (lambda host: None),
        capabilities=capabilities,
        switches={
            "phone": [Switch("phone review", phone_auto), Switch("phone reminder", connection_reminder),
                      Switch("phone evidence", evidence_monitor)],
            "pc": [Switch("pc protection", pc), Switch("routing history", RoutingHistory(PC_ROOT))],
            "trackerLists": [Switch("tracker lists", tracker_lists.ListUpdater())],
            "any": [Switch("inventory", inventory,
                           lambda s: s.start(pc, capabilities, scan_paired_iphone_apps, profiles))],
            "capabilities": [Switch("capability monitor", capabilities)],
            "outlook": [Switch("outlook", mail)],
            "defender": [Switch("defender", defender)],
            "tempCleanup": [Switch("temp cleanup", cleanup)],
        },
    )
    state.settings, state.features, state.listeners = user_settings, features, listeners
    features.start()
    tray = None if args.no_tray else tray_icon.start(f"http://127.0.0.1:{args.web_port}")
    if not args.no_tray and user_settings.enabled("outlook"):
        tray_icon.start_mail(mail.request_show, mail.request_copy, mail.request_sync)
    try:   # each thread's name and Windows ID, so the one taking the processor can be named (thread_map.py)
        import thread_map

        thread_map.start(PC_ROOT / "threads.json")
    except Exception as exc:  # noqa: BLE001 - a measuring aid never stops protection
        logging.warning("thread map unavailable: %s", exc)
    try:
        dashboard.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        tray_icon.stop(tray)
        dashboard.shutdown()
        listeners.close()
        classifications.shutdown()
        for items in features.switches.values():
            for switch in items:
                switch.set(False)
        dashboard.server_close()
if __name__ == "__main__":
    main()
