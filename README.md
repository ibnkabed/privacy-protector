# Privacy Protector

**See who tracks you from your PC and your phone, and block it. Free, with no account and no cloud.**

[![Watch the Privacy Protector demo](docs/screenshots/demo.gif)](https://youtu.be/isEvATa2uew)

[Website](https://privacy-protector.pages.dev) · [Watch the full video on YouTube](https://youtu.be/isEvATa2uew)

<p align="center">
  <a href="https://github.com/ibnkabed/privacy-protector-desktop/releases/latest"><img src="https://img.shields.io/badge/Windows-download%20the%20installer-1E7BF5?style=for-the-badge" alt="Download for Windows"></a>
  &nbsp;
  <a href="https://github.com/ibnkabed/privacy-protector-desktop/releases/latest/download/PrivacyProtector-Mac.dmg"><img src="https://img.shields.io/badge/Mac-download%20the%20DMG-111111?style=for-the-badge&logo=apple&logoColor=white" alt="Download for Mac"></a>
</p>

**You choose what is protected.** Privacy Protector is a free, open-source privacy guard for Windows that
can protect your **phone**, your **PC**, or **both**, and you decide which. Every part of it has its own
switch in Settings: turn a protection on and it works at once; turn it off and it stops and undoes
everything it changed in Windows. Nothing is on until you choose it. **Privacy Protector for Mac** protects your
phone from a Mac (see [Privacy Protector for Mac](#privacy-protector-for-mac)).

- **Phone protection:** your phone uses this PC as its DNS server; trackers and intrusive domains are
  blocked before the phone ever connects to them.
- **PC protection:** the PC's own DNS goes through the same engine, and because Windows records which
  program asked for each name, every domain is tied to the program that called it.
- **Device access:** see which programs used the microphone, camera, location and contacts, and when;
  each kind has its own switch.
- **Optional extras, each off until you want it:** Outlook mail checking, Windows Defender status,
  a daily temp-file cleanup, and an AI second opinion on unclear domains with your own provider keys.

Everything runs on your computer. There is no account, no cloud service and no telemetry.

![Privacy Protector dashboard](docs/screenshots/dashboard.png)

## Quick start

1. Download **`PrivacyProtector-Setup-<version>.exe`** from
   [Releases](https://github.com/ibnkabed/privacy-protector-desktop/releases) and run it. The installer and
   `PrivacyProtector.exe` are built on GitHub Actions directly from this repository and are not code-signed
   yet (see [Code signing policy](#code-signing-policy)); SHA-256 checksums are published with every release.
2. Privacy Protector opens in your browser at `http://127.0.0.1:8733` and asks **what you want to
   protect**: your phone, this PC, both, or nothing yet.
3. If you chose the phone: set your phone's Wi-Fi DNS server to this PC's local address, the first line in
   Settings, with a Copy button; a notification tells you if it ever changes. If you chose the PC: approve the one Windows prompt; your DNS switches to the engine.

To run from source instead (Python 3.12 or newer):

```powershell
git clone https://github.com/ibnkabed/privacy-protector-desktop.git
cd privacy-protector
python -m pip install -r requirements.txt
.\Start-Privacy-Protector.ps1
```

## Privacy Protector for Mac

Download **`PrivacyProtector-Mac.dmg`** from [Releases](https://github.com/ibnkabed/privacy-protector-desktop/releases/latest)
(a Mac with Apple silicon, macOS 12 or later), open it and drag Privacy Protector to Applications. It runs the same
engine as the Windows version, with the same dashboard in a normal Mac window: closing the window only minimizes it, so
protection keeps running; Quit (⌘Q) stops it. It opens by itself at login, minimized. Its data is in
`~/Library/Application Support/Privacy Protector`.

**Open Anyway, once:** the Mac version is free and not notarized by Apple (it is signed ad hoc), so the first time
macOS says it can't be opened. Open **System Settings › Privacy & Security**, scroll down to the message about
Privacy Protector, click **Open Anyway** and confirm. macOS also asks once to let it reach devices on your local
network: allow it, or your phone can't ask the Mac for names.

**What the Mac version does:** phone protection (your phone uses the Mac as its DNS server, with the same review,
safety gate and blocking), public tracker lists, the optional AI review with your own keys, your trusted lists, the
Review and Activity views, and a macOS notification when the Mac's address changes.

**What it leaves out, because it reads or changes Windows itself and macOS has no counterpart it could use without
administrator rights or Apple's paid signing:**

- **PC protection:** it changes Windows' DNS settings and ties every domain to the program that asked for it from the
  Windows DNS client log; macOS keeps no such per-program log, so the Mac itself is not filtered and the PC view is hidden.
- **Device access:** it reads Windows' own microphone, camera, location and contacts log; macOS keeps that record in a
  protected database (TCC) that needs Full Disk Access.
- **Outlook mail** (classic Outlook's COM interface), **Windows Defender** and the **temp cleanup** are Windows parts.
- **Check Developer Mode** and the other iPhone USB extras use the PC's iPhone pairing; on a Mac it is kept where only
  the system can read it.

## What the application does

| Switch | What it does | What it changes in Windows | Turning it off |
|---|---|---|---|
| Phone protection | Answers DNS for devices on your home network | Two inbound firewall rules for port 53, private networks and your local subnet only | Removes the rules; the engine stops listening on the network |
| PC protection | Answers the PC's own DNS and blocks what the review marks unsafe | The adapters' DNS servers, browser secure-DNS policy, the DNS client log, and a one-minute watchdog task | Restores the saved DNS settings and removes the watchdog |
| Public tracker lists | Downloads EasyPrivacy, AdGuard DNS and OISD weekly, so more trackers are recognized without AI | Nothing | Stops downloading and deletes the lists |
| Device access | Records microphone, camera, location and contacts use per program | Optionally a task that copies Windows' own access log so it can be read | Stops recording; removes the task |
| Outlook mail | Checks each new message in classic Outlook against phishing and malware lists; removes dangerous mail, moves suspect mail to Junk, has Defender scan attachments | Nothing | Stops checking and downloading the threat lists |
| Windows Defender | Shows Defender's state and detections; asks it to scan new downloads | Nothing (it never changes Defender's settings) | Stops reading |
| Temp cleanup | Deletes temporary files untouched for a week, daily at 9 pm, after you approve the first run | Nothing | Stops cleaning |
| AI review | Asks AI providers you add for a second reading of unclear domains | Nothing | No request leaves the PC |

Turning on phone or PC protection, or the Windows access-log copy, asks for administrator approval once
through the normal Windows prompt. If you decline, nothing changes and Settings says so.

**If the engine stops,** the PC's internet keeps working: the watchdog switches the PC to a public
resolver within a minute and back when the engine returns.

### How a domain is judged

1. **The local engine** studies every new domain: a built-in catalog of known trackers and services,
   the shape of the name, which apps call it, and a bounded look at its public HTTPS page. Each domain
   gets a colour (green, orange or red), a reason and a confidence.
2. **The safety gate** keeps anything a program needs to work open: system infrastructure, sign-in,
   certificates, updates, the program's own publisher, and every host or program you trusted in Settings.
3. **Optional AI review** (only if you turn it on and add a provider): a *writer* reads the domain first,
   the *jury* decides, and the *judge* confirms or overturns before anything is blocked. One provider can
   hold all three roles. Built-in protection rules always win over the models: health and fitness data
   belongs to you, attendance apps may use location at check-in, infrastructure is never blocked, and doubt
   never blocks.
   **Without AI review** the built-in rules decide, with no model and no key: documented trackers, ad networks and
   attribution services are blocked from the catalog. Anything else needs two pieces of evidence to be blocked (two
   public tracker lists, or a list and a name that says it collects data); one piece is only watched.
4. **Only red that is safe to block is blocked.** If a program then insists on a blocked domain in a way
   that shows it needs it, the block is lifted automatically.

## Architecture

```
phone ──DNS──┐                     ┌─► DNS-over-HTTPS upstream (Cloudflare, Google)
             ├─► DNS engine ──────┤
PC ────DNS───┘   (policy, cache)   └─► block (NXDOMAIN) for blocked names
                      │
                      ├─► domain classifier (catalog, evidence, HTTPS metadata)
                      ├─► PC attribution (Windows DNS client log + TCP table)
                      ├─► safety gate ─► optional AI review (writer, jury, judge)
                      ├─► capability monitor (Windows access log, live microphone sessions)
                      └─► dashboard + local API on 127.0.0.1:8733, tray light
```

| Module | Role |
|---|---|
| `dns_engine.py` | UDP/TCP DNS, exact-domain policy, TTL cache, DoH forwarding with failover |
| `domain_classifier.py`, `domain_verdicts.py` | Evidence-based colour, reason and confidence for every domain |
| `pc_protection.py` | PC attribution, safety gate, automatic blocking and its post-block guard |
| `phone_auto.py` | The same automatic blocking for the phone |
| `capability_monitor.py`, `capability_judge.py` | Device-access history and its verdict per program |
| `ai_providers.py`, `ai_reviewer.py` | Optional review with your own providers |
| `user_rules.py`, `user_exceptions.py` | Built-in protection rules, and what you trust |
| `settings.py`, `features.py` | Your switches, and starting or stopping each part |
| `app.py` | The engine process: dashboard server and local API |
| `privacy_protector.py` | The program's entry point (`PrivacyProtector.exe`) |

## User interface

The dashboard is a night sky: each **planet** is a program on the PC or an app on the phone, and its colour
is its state: white when everything intrusive is blocked, yellow when something waits for a decision or
can't be enforced, red when something intrusive still gets through. The **core** in the middle is the
engine itself. Click a planet for its domains and device access, with Block, Allow and Monitor buttons;
click the core for the engine's health.

The bar holds PC / Phone views, Review, Activity, phone permissions, Defender and Outlook, the model log
and usage, model checks, and **Settings**. The interface is in English by default; choose **العربية** in
Settings for a full Arabic interface laid out right to left.

![Settings](docs/screenshots/settings.png)

A tray light shows the same state next to the clock: white (nothing to report), yellow (a note), orange
(AI providers reached their daily limit), green (a review is deciding now), red (something needs you).

## Check Developer Mode

With phone protection on and an iPhone paired over USB, **Settings → iPhone → Check developer mode** reads
whether Developer Mode is on. Apps can see when it is, and some refuse to run; it is truly hidden only when
it is off on the iPhone (Settings → Privacy & Security → Developer Mode → Off). The check is read-only: the
app never injects code, never bypasses app checks, and never modifies an app.

## Privacy and transparency

- **Everything stays on this computer.** Domain history, decisions, device-access records and settings are
  in `%LOCALAPPDATA%\PrivacyProtector\data`. Nothing is uploaded.
- **Device access records** hold the program's name and path, the kind of access (microphone, camera,
  location, contacts), and when it started and stopped. They come from Windows' own access log and live
  microphone sessions. They are kept until you delete them; turn the switch off to stop recording.
- **AI review is off by default.** When you turn it on, only the domain name and public facts about it
  (its category, its HTTPS page title, which kind of app calls it) go to the providers you added, never
  a program path, your name, or your files. Your keys are stored only in your local data folder.
- **Public tracker lists** are plain files downloaded from their publishers; only the file is requested, and no
  domain you visit is sent.
- **Mail checking** reads each new message on this PC only. With it on, the app downloads four public phishing and
  malware lists every 6 hours (only the files are requested), fetches a message's own images from their sender's
  host, skipping blocked and tracking hosts, so they show at their size, and has Defender scan attachments
  locally. No message, address or link is sent anywhere.
- **The dashboard** listens on `127.0.0.1` only, refuses requests that name another host (DNS rebinding),
  and accepts changes only with a per-run session token, so a web page open in your browser cannot drive it.

## Local API

All endpoints are on `http://127.0.0.1:8733`. Requests that change something need the header
`X-Privacy-Protector-Token` with the value from `GET /api/session`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health`, `/api/status` | Engine health and status |
| GET/POST | `/api/settings` | Your switches and language |
| GET/POST | `/api/user-exceptions` | Trusted hosts, programs and apps |
| GET/POST | `/api/ai/providers` | AI providers (keys are never returned) |
| GET/POST/DELETE | `/api/policy` | Phone exact-domain rules |
| GET | `/api/pc/status`, `/api/pc/domains`, `/api/pc/capabilities` | PC protection and device access |
| POST | `/api/pc/decision` | Block, allow or reset a PC domain |
| GET | `/api/classifications`, `/api/logs`, `/api/apps` | Domain study, activity, phone apps |
| POST | `/api/dns/self-test` | DNS self-test |
| DELETE | `/api/dns/cache`, `/api/logs` | Clear the cache or the activity log |
| GET | `/go?…` | Opens a link you clicked in a mail message, once, even if its domain is blocked |

## Storage layout

```
%LOCALAPPDATA%\PrivacyProtector\data\
  settings.json                your switches and language
  policy.json                  phone exact-domain rules
  apps.json                    phone apps seen in reports and on the paired iPhone
  domain-classifications.json  the study of every domain seen
  dns-activity.ndjson          recent DNS activity
  user-exceptions.json         what you trust
  ai-providers.json            AI providers and keys (only if you add them)
  tracker-lists\               public tracker lists (only while their switch is on)
  threat-lists\                public phishing and malware lists (only while mail checking is on)
  excluded-drives.json         drives the program scan skips (optional)
  pc\                          PC policy, domains, decisions, device access, Defender and mail state
```

Set `PRIVACY_PROTECTOR_DATA_DIR` to keep the data elsewhere.

## Runtime requirements

- Windows 10 or 11, 64-bit; or, for Privacy Protector for Mac, a Mac with Apple silicon and macOS 12 or later.
- The installer includes everything. From source: Python 3.12+ and `requirements.txt`.
- Phone protection: the phone and the PC on the same home network, and port 53 free on the PC
  (Windows' Internet Connection Sharing uses it when turned on).
- iPhone USB features (developer-mode check, app list, packet attribution) need an iPhone paired with this PC.

## Uninstall

Use **Settings → Apps → Privacy Protector → Uninstall**. The uninstaller stops the engine and undoes every
Windows change: DNS servers, firewall rules (including version 1's), the watchdog and access-log tasks, and
the sign-in entry. Your data stays in `%LOCALAPPDATA%\PrivacyProtector\data`; delete that folder to remove it.

From a source checkout, run in an administrator PowerShell window:

```powershell
.\Uninstall-Privacy-Protector.ps1
```

Add `-RemoveData` to delete the data too.

## Upgrading from 1.x

Version 1 was a phone-only DNS monitor with a classic dashboard. Version 2 replaces it: it reads the same data
folder, so your rules and apps are kept, and it asks once what you want to protect before changing anything.

## Tests

```powershell
python -m unittest discover -s tests -v
```

The suite runs on Windows in GitHub Actions for every push. `.github/workflows/mac.yml` builds Privacy Protector for
Mac on a macOS runner (`python mac/build.py`): it runs the engine's tests that apply to a Mac and `tests/test_mac.py`,
checks the built app, opens it, turns phone protection on through its own dashboard and asks its DNS engine a name. It uses only synthetic data and temporary folders,
needs no internet, and includes a scanner that blocks personal data from the repository.

## Known limitations

- Windows, and on a Mac phone protection only (see [Privacy Protector for Mac](#privacy-protector-for-mac)). The phone side works with any phone that lets you set its DNS server; the USB extras are iPhone only.
- DNS-level blocking sees names, not content. An app that uses its own encrypted DNS, or connects to a raw IP
  address, is not filtered (the dashboard lists such addresses but cannot block them by name).
- Windows does not record which website inside a browser used the camera or microphone; it records the browser.
- The AI review can only be as good as the providers you add; the built-in rules and the safety gate stay in charge.
- The Arabic interface translates the dashboard; reasons written by the engine for each domain stay in English.

## Code signing policy

**Status: release files are not code-signed yet,** so Windows may show its SmartScreen notice when you run the
installer. Release files are built on GitHub Actions directly from this repository's tagged source; nothing is
built on a personal computer, and each release publishes its SHA-256 checksums. The release workflow is ready to
sign through [SignPath](https://signpath.io) once a certificate is available.

- **Committers and reviewers:** IbnKabed, the project owner
- **Approvers:** IbnKabed, the project owner
- **Privacy:** this program will not transfer any information to other networked systems unless specifically
  requested by the user or the person installing or operating it. The only connections it makes on its own are
  DNS-over-HTTPS lookups for the names your devices ask for, and a bounded fetch of a domain's public HTTPS page
  title during its study. Public tracker lists, when you turn them on, download three list files and send nothing
  about you; mail checking, when you turn it on, downloads four threat-list files and fetches the images of
  messages you receive, skipping blocked hosts; AI review, when you turn it on, contacts only the providers you configure.

## Support

A problem or a question? Write on the [support page](https://ibnkabed-support.pages.dev/?app=privacy-protector&lang=en), or choose Support in the app.

## License

Copyright (c) 2026 IbnKabed

Privacy Protector is free software under the GNU Affero General Public License v3.0 or later; see
[LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party components and their licenses are listed in NOTICE.

- **2026-11-08:** The tray icon: a fault that clears by itself shows green "Previous alert resolved" for 5 seconds before white (`tray_icon.settle`), tested in `tests/test_tray_resolved.py`.
