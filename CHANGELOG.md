# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and this project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [3.0.2] - 2027-01-02

### Changed

- The links in the installer point straight to the project's new address on GitHub, `privacy-protector-desktop`.

## [3.0.1] - 2026-12-30

### Added

- **Support** in the settings: opens the support page in your browser, where you can report a problem or ask a question.

## [3.0.0] - 2026-12-20

Rebuilt from the current engine: faster, lighter on Windows, and a much stronger mail guard.

### Added

- **Mail fraud detector:** every new Outlook message is checked against public phishing and malware lists
  (phishing-filter, URLhaus filter, Phishing Army, OpenPhish, refreshed every 6 hours while mail checking is on),
  link text that hides a different address, look-alike brand domains, failed sender authentication and risky
  attachments. Sure fraud is removed; weaker signs move the message to its account's Junk folder, where it can be
  restored.
- **Attachments scanned by Defender** before you open them (images are skipped).
- **Links in mail open even when their domain is blocked,** once, when you click them yourself: the click is your
  decision. Links on the threat lists stay closed.
- **Mail images show at their intended size** while tracking pixels stay blocked.
- **The mail envelope in the tray** is green for new important mail, gray for ads, white when nothing is new and
  orange when Outlook is closed or a mail account is disconnected. Its menu copies a received sign-in code and
  refreshes the mail accounts.
- Reserved names that never leave the PC (such as `.home.arpa` or `.invalid`) are marked as decided instead of waiting for review.

### Changed

- Windows is read through its own APIs instead of PowerShell: processes, network adapters, routes, installed apps,
  Defender, event logs and file signatures. Fewer windows flash and the engine uses less CPU.
- The domain study saves less often and only what changed, so large histories no longer slow the PC.
- Program scans can skip drives you list in `excluded-drives.json` in the data folder.

### Fixed

- A brief incomplete answer from a DNS provider (a CNAME with no address) could leave a site unreachable for over
  half an hour. It is now cached only briefly, and the other provider is asked for the missing address.

## [2.1.1] - 2026-11-04

### Fixed

- A new install could not start: the engine stopped at launch when its data folder did not exist yet. Upgrades from
  an existing install were not affected.

## [2.1.0] - 2026-11-04

It decides without AI by default, and every install keeps its rules and apps.

### Added

- **Built-in rules that decide without AI:** outside the catalog, a domain is blocked only on two pieces of evidence,
  and one piece is watched; domains that reveal the device's location or identity are flagged.
- **Public tracker lists** (EasyPrivacy, AdGuard DNS, OISD) behind their own switch, updated weekly, with size checks
  that keep the last good copy. The first-run wizard turns them on when you choose to protect something.
- **PC address** as the first line of Settings with a Copy button, and a notification when it changes.
- **A record of the periods the PC left protection**; the last one shows in Settings.

### Changed

- Settings shows the engine's uptime, and the DNS self-test says it resets when the engine restarts.
- Red in the tray and the core is kept for protection faults; decisions waiting for you are yellow.

### Fixed

- A failed check of the network adapters no longer shows the PC as "not protected": it shows "checking…" and runs
  again within seconds.
- The phone apps list no longer fails when a domain's app context differs in case from the app's name.
- With ten programs or fewer, planets no longer line up in one straight line.
- Arabic: the AI providers section, input hints, publisher, hit counts and "minutes ago" are translated correctly.

### Removed

- The Monitor button and adding an app by hand: every app already appears as a planet, and its verdict is automatic.

## [2.0.0] - 2026-11-03

A major update. It reads version 1's data folder, keeps your rules and apps, and asks once what you want
to protect before it changes anything.

### Added

- **Your choice of what is protected.** Settings has a switch for every part: phone protection, PC
  protection, device access (with a switch per kind: microphone, camera, location, contacts), Outlook mail,
  Windows Defender, temp cleanup and AI review. Each works at once and, when turned off, stops and undoes
  what it changed in Windows. A first-run wizard asks whether to protect the phone, the PC, both, or nothing.
- **PC protection.** The PC's own DNS goes through the engine; each domain is tied to the program that asked
  for it (Windows DNS client log and TCP table); a safety gate keeps what programs need open; a watchdog falls
  back to a public resolver within a minute if the engine stops.
- **Device access monitoring** from Windows' own access log and live microphone sessions, with a verdict per
  program and per kind of access.
- **Optional AI review** with providers you add (OpenAI-compatible or Anthropic) and your own keys: a writer
  reads, a jury decides, a judge confirms; daily limits per provider; built-in protection rules always win.
- **Trusted hosts, programs and apps** you list in Settings are never blocked or flagged.
- **Outlook mail checking**, **Windows Defender status** with download scans, and a **daily temp cleanup**,
  each off until you turn it on.
- **A new dashboard**: programs and apps as planets around the engine, coloured by whether anything intrusive
  still gets through; a tray light with the same state.
- **Arabic interface** with right-to-left layout, alongside English (the default).
- **Windows installer and `PrivacyProtector.exe`**, built on GitHub Actions from this repository, with
  checksums; the uninstaller undoes every Windows change, including version 1's firewall rules.
- `Uninstall-Privacy-Protector.ps1` for source checkouts.

### Changed

- The dashboard refuses requests naming another host (DNS rebinding) and needs a per-run session token for
  every change (CSRF).
- The DNS engine listens on the network only while phone protection is on, on this PC only while PC
  protection alone is on, and nowhere while both are off.
- The default DNS port is 53.

### Removed

- The classic dashboard, the Edge launcher, the VBS and CMD launchers, the desktop-shortcut script and
  `Prepare-iPhone-Connection.ps1`; Settings and the installer replace them.

## Before 2.0

Version 1 (September 2026) was a phone-only DNS monitor for an iPhone, with a classic dashboard. Version 2
replaced it and is the only supported version.
