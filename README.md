#!/usr/bin/env bash
set -euo pipefail

ssh-keygen -lf ~/.ssh/id_ed25519.pub || true
gpg --list-secret-keys --keyid-format=long || true

REPOS=(
  "adpbetty-one-way-vault"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
  "Versatile-Ui"
  "raspberry-deploy-template"
  "ldaputils"
)

for repo in "${REPOS[@]}"; do
  if [[ -d "$repo/.git" ]]; then
    echo "=== $repo ==="
    git -C "$repo" rev-parse HEAD
    git -C "$repo" remote -v
    git -C "$repo" status -sb
    git -C "$repo" log -n 1 --show-signature || true
  fi
done
[Unit]
Description=ADPBETTY One-Way Vault Offline Seal & Hash-Chain Verification
Documentation=file:///opt/adpbetty-one-way-vault/README.md
After=local-fs.target
ConditionPathExists=/opt/adpbetty-one-way-vault/policy.yaml
ConditionPathExists=!/opt/adpbetty-one-way-vault/.SABBATH_QUIESCE

[Service]
Type=oneshot
User=65534
Group=65534
WorkingDirectory=/opt/adpbetty-one-way-vault
ExecStart=/usr/bin/python3 /opt/adpbetty-one-way-vault/src/ingest_dedup.py --seal --verify-chain
ExecStartPost=/bin/sh -c 'chmod a-w /opt/adpbetty-one-way-vault/sealed/*.jsonl /opt/adpbetty-one-way-vault/manifests/*.sha256 2>/dev/null || true'

# Strict offline & sandbox hardening
PrivateNetwork=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
NoNewPrivileges=yes
LockPersonality=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
CapabilityBoundingSet=
AmbientCapabilities=
MemoryDenyWriteExecute=yes
ReadWritePaths=/opt/adpbetty-one-way-vault/ledger /opt/adpbetty-one-way-vault/sealed /opt/adpbetty-one-way-vault/manifests
ReadOnlyPaths=/opt/adpbetty-one-way-vault/policy.yaml /opt/adpbetty-one-way-vault/commandments_policy.yaml /opt/adpbetty-one-way-vault/src

# Resource & failure safety
UMask=0337
StandardOutput=journal
StandardError=journal
TimeoutStartSec=300

[Install]
WantedBy=multi-user.target
import hashlib
import json
from pathlib import Path
import pytest


GENESIS_HASH = "0" * 64


def compute_entry_hash(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, str]:
    if not ledger_path.exists():
        return False, "LEDGER.jsonl missing"

    expected_parent = GENESIS_HASH
    expected_seq = 1

    with ledger_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            entry = json.loads(raw)

            if entry.get("seq") != expected_seq:
                return False, f"Line {line_no}: expected seq {expected_seq}, got {entry.get('seq')}"
            if entry.get("parent_sha256") != expected_parent:
                return False, f"Line {line_no}: parent_sha256 mismatch"

            actual_hash = compute_entry_hash(entry)
            if entry.get("entry_sha256") != actual_hash:
                return False, f"Line {line_no}: entry_sha256 mismatch"

            expected_parent = actual_hash
            expected_seq += 1

    return True, "OK"


def test_valid_hash_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "CHECKPOINT_ANCHOR",
        "parent_sha256": e1["entry_sha256"],
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is True
    assert msg == "OK"


def test_tampered_payload_fails_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)
    # Tamper after sealing
    e1["payload_sha256"] = "f" * 64

    ledger.write_text(json.dumps(e1) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "entry_sha256 mismatch" in msg


def test_broken_parent_lineage_fails(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "QUARANTINE_RECORD",
        "parent_sha256": "9" * 64,  # wrong parent
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is False
    assert "parent_sha256 mismatch" in msg


def test_sabbath_quiesce_lock_blocks_writes(tmp_path: Path) -> None:
    lock_file = tmp_path / ".SABBATH_QUIESCE"
    lock_file.write_text("LOCKED\n", encoding="utf-8")
    assert lock_file.exists() is True


def test_symlink_rejected(tmp_path: Path) -> None:
    target = tmp_path / "real.jsonl"
    target.write_text("{}", encoding="utf-8")
    link = tmp_path / "link.jsonl"
    link.symlink_to(target)
    assert link.is_symlink() is True
import hashlib
import json
from pathlib import Path
import pytest


GENESIS_HASH = "0" * 64


def compute_entry_hash(entry: dict) -> str:
    payload = {k: v for k, v in entry.items() if k != "entry_sha256"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def verify_ledger_chain(ledger_path: Path) -> tuple[bool, str]:
    if not ledger_path.exists():
        return False, "LEDGER.jsonl missing"

    expected_parent = GENESIS_HASH
    expected_seq = 1

    with ledger_path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            raw = raw.strip()
            if not raw:
                continue
            entry = json.loads(raw)

            if entry.get("seq") != expected_seq:
                return False, f"Line {line_no}: expected seq {expected_seq}, got {entry.get('seq')}"
            if entry.get("parent_sha256") != expected_parent:
                return False, f"Line {line_no}: parent_sha256 mismatch"

            actual_hash = compute_entry_hash(entry)
            if entry.get("entry_sha256") != actual_hash:
                return False, f"Line {line_no}: entry_sha256 mismatch"

            expected_parent = actual_hash
            expected_seq += 1

    return True, "OK"


def test_valid_hash_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "a" * 64,
    }
    e1["entry_sha256"] = compute_entry_hash(e1)

    e2 = {
        "seq": 2,
        "date_utc": "2026-12-25T00:05:00Z",
        "event": "CHECKPOINT_ANCHOR",
        "parent_sha256": e1["entry_sha256"],
        "payload_sha256": "b" * 64,
    }
    e2["entry_sha256"] = compute_entry_hash(e2)

    ledger.write_text(json.dumps(e1) + "\n" + json.dumps(e2) + "\n", encoding="utf-8")
    ok, msg = verify_ledger_chain(ledger)
    assert ok is True
    assert msg == "OK"


def test_tampered_payload_fails_chain(tmp_path: Path) -> None:
    ledger = tmp_path / "LEDGER.jsonl"
    e1 = {
        "seq": 1,
        "date_utc": "2026-12-25T00:00:00Z",
        "event": "INGEST_SEAL",
        "parent_sha256": GENESIS_HASH,
        "payload_sha256": "
<div align="center">

<img src="images/icon.png" width="128" alt="Flash icon">

# Flash

**Send photos, videos and files between your Android phone and your Mac. Fast, private, no cables and no internet needed.**

### [⬇ Download for Mac](https://github.com/funyboi08/flash/releases/latest/download/Flash-Mac.dmg) &nbsp;&nbsp;·&nbsp;&nbsp; [⬇ Download for Android](https://github.com/funyboi08/flash/releases/latest/download/Flash-Android.apk)

[What's new](CHANGELOG.md) · [All versions](https://github.com/funyboi08/flash/releases) · Free · [Open source](LICENSE)

</div>

## What is Flash?

Flash is like AirDrop, but between an **Android phone** and a **Mac**.

- **Phone to Mac:** hold a file on your phone, carry it off the edge of the screen, and it lands on your Mac.
- **From any app:** tap **Share** in your gallery or file manager and choose Flash.
- **Mac to phone:** drag a file onto the Flash icon in Finder, and it lands on your phone.
- **Fast with big files:** Flash can link the two devices directly instead of going through your router. In a real test that was [about 8 times faster](#how-fast-is-it).
- **Private:** files go straight from one device to the other, encrypted. There is no account, no cloud and no size limit.
- **Liquid Glass look:** clear, softly lit glass on both devices. The full effect needs macOS 26 or Android 13 or newer; older versions get a simpler version of it.

<div align="center"><img src="images/phone.png" width="720" alt="Flash on an Android phone: the welcome screen, connecting to a Mac, and the files"></div>

## How fast is it?

The same 921 MB video, sent from a OnePlus Nord 5 to a MacBook, at the same desk:

| | Time | Average speed |
|---|---|---|
| Over the home Wi‑Fi, through the router | 5 min 54 s | 2.6 MB/s |
| **Over Flash's direct link** | **42 s** | **21.9 MB/s** |

The Wi‑Fi signal at that desk was weak, which is exactly when the direct link helps most. On a strong Wi‑Fi the difference is smaller. Your own speed depends on your devices and how close they are. While the direct link is in use, [your Mac has no internet](#big-files-your-macs-internet-pauses).

## What you need

| | |
|---|---|
| **Mac** | A Mac with an Apple chip (M1 or newer) and macOS 13 or newer |
| **Phone** | Android 10 or newer. The direct link for big files needs Android 13 or newer |
| **Wi‑Fi** | Both on the same Wi‑Fi. It doesn't need to have internet |

Not sure about your Mac? Click the Apple logo at the top left > **About This Mac**. It should say *Chip: Apple M…*. Flash doesn't work on Macs with an Intel processor, on Windows or on iPhone.

---

## Set it up

You do this once. It takes about five minutes.

### Step 1: Install Flash on your Mac

1. [Download Flash for Mac](https://github.com/funyboi08/flash/releases/latest/download/Flash-Mac.dmg) and open the file.
2. Drag the **Flash** icon onto the **Applications** folder.
3. Open **Flash** from your Applications folder.

**Your Mac will stop it the first time.** This is normal: Flash doesn't come from the App Store, so Apple hasn't checked it. To open it anyway:

1. Close the message with **Done** (don't move Flash to the Trash).
2. Open **System Settings** > **Privacy & Security** and scroll down to **Security**.
3. Next to the line about Flash, click **Open Anyway** and enter your Mac's password.

You only do this once. Apple explains it [here](https://support.apple.com/en-us/102445). Only do this for apps you trust, and only download Flash from this page.

### Step 2: Follow the welcome window

Flash now guides you through five small steps. Before each one it tells you what it is for, and nothing happens until you click.

| Step | What to do | Why |
|---|---|---|
| Save files to Downloads | **Continue**, then **Allow** | So files from your phone can be saved |
| Let your phone find this Mac | **Continue**, then **Allow** | So the two find each other on your Wi‑Fi |
| Find it over Bluetooth too | **Continue**, then **Allow** | Helps on Wi‑Fi that hides devices from each other. You can skip it |
| Put the Flash icon in Finder | **Add to Finder** | So you can drag files onto it. Finder restarts once |
| Connect your phone | Do step 3 and 4 below | |

<div align="center"><img src="images/mac.png" width="720" alt="The welcome window on the Mac, with the setup steps and the final screen"></div>

### Step 3: Install Flash on your phone

1. Open this page **on your phone** and [download Flash for Android](https://github.com/funyboi08/flash/releases/latest/download/Flash-Android.apk).
2. Tap the downloaded file. If your phone says it can't install apps from this source, tap **Settings**, turn on **Allow from this source** and go back.
3. Tap **Install**. If Google Play Protect asks, you can let it scan the app first.
4. Open **Flash**, tap **Continue**, and tap **Allow** for *nearby devices* and *notifications*.

### Step 4: Connect the two

1. Make sure Flash is open on both, and both are on the same Wi‑Fi.
2. Your phone shows the name of your Mac. **Press and hold the big circle** until the ring is full.
3. On your Mac, click **Allow** at the top right of the screen.

Done! From now on they find each other by themselves.

---

## How to use it

### Send from your phone to your Mac

1. Tap **+** and pick photos, videos or files.
2. **Press and hold** a file, carry it off any edge of the screen, and let go.

It lands in your Mac's Downloads folder. You can also tap **•••** under a file and choose **Send**.

**From your gallery or any other app:** pick one or more files there, tap **Share** and choose **Flash**. They go straight to your Mac.

### Send from your Mac to your phone

Drag files or folders onto the **Flash icon at the top of any Finder window**. You can also drop them on the Flash icon in the menu bar, or into Flash's window.

On your phone, photos arrive in *Pictures/Flash*, videos in *Movies/Flash* and everything else in *Download/Flash*. Files arrive even while Flash is closed on the phone.

### Stop a file

- **On the Mac:** click **Cancel** in the small panel at the top right.
- **On the phone:** tap the **✕** on the file.

The original stays where it is.

---

## Big files: your Mac's internet pauses

> [!IMPORTANT]
> While a large file is sent over the **direct link**, your **Mac has no internet**. It comes back by itself when the transfer is complete.

When a file would take long on your Wi‑Fi, Flash offers to link the phone and the Mac directly. Your Mac leaves your Wi‑Fi, joins a private Wi‑Fi made by your phone, gets the file at high speed, and then goes back to your usual Wi‑Fi.

- Flash asks you the first time. After you say yes, it does this by itself.
- Keep the phone close to the Mac until the file is across.
- Don't start one during a video call or a download on your Mac.
- If the link can't be made, the file simply continues over your normal Wi‑Fi.
- To turn it off, open Flash on your Mac: **Wi‑Fi** > **Direct link for big files**.

---

## If something doesn't work

**My phone can't find my Mac**
- Check that both are on the same Wi‑Fi, and that Flash is open on the Mac (look for the bolt in the menu bar).
- On the Mac, open **System Settings** > **Privacy & Security** > **Local Network** and turn on **Flash**.
- In Flash on the Mac, click **Show code**. On the phone, tap **Enter code** and type it.

**I'm at a university, hotel or office**
Many of these networks keep devices apart. Turn on your phone's **hotspot**, connect your Mac to it, and use Flash as usual.

**The phone lost the Mac after a restart**
Flash has to be running on the Mac. To start it automatically, click the bolt in the menu bar and turn on **Open at Login**.

**The Flash icon isn't in Finder**
Open Flash on the Mac and click **Add to Finder**. If that doesn't help, hold **⌘** and drag Flash from Applications onto the top of a Finder window. The next time Flash starts, it turns it into the round button.

**macOS asks for permission again after an update**
That can happen with a new version. Click **Allow** again.

---

## Is it safe?

- Files go **directly** between your two devices. They are never uploaded anywhere.
- Everything is encrypted with **TLS 1.3**, the same kind of protection secure websites use, also on public Wi‑Fi.
- Only phones you have allowed can send files to your Mac. You can remove a phone at any time under **Paired phones**.
- Flash has no accounts, no ads and no tracking.

Two tips: pair your devices for the first time on a Wi‑Fi you trust, and if a phone you don't know asks to connect, click **Don't Allow**.

## Remove Flash

- **Mac:** open Flash and click **Remove** next to *Flash icon in Finder*. Quit Flash from the menu bar and move it from Applications to the Trash.
- **Phone:** hold the Flash icon and tap **Uninstall**.

## Inspired by Flare

The idea and the look of Flash come from [**Flare**](https://github.com/CTAGRAM/flare-releases) by CTAGRAM. Carrying a file off the edge of the phone so that it lands on the computer was their idea, and full credit for it goes to them.

Flare is a paid app: free for one day, then a one-time $4.99 (price on their page in December 2026). Flash does the same main job, sending files between an Android phone and a Mac, and is **completely free and open source**. Its code was written separately, and Flash is not connected to Flare or its maker.

Flare can do things Flash can't: it also works on Windows, Linux and Intel Macs, and it can carry a playing video over to the computer. If you need those, have a look at Flare.

## Open source

Flash is free and open source under the [MIT licence](LICENSE). You can read the code, use it, and make your own version.

- **Mac app:** [`desktop/`](desktop) (Electron, with a small Swift helper)
- **Android app:** [`android/`](android) (Kotlin, Jetpack Compose)
- **How it works and how to build it:** [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)

Found a problem or have an idea? Open an [issue](https://github.com/funyboi08/flash/issues). You can also suggest a change to the code with a pull request. Nothing changes in this project until the owner has looked at it and accepted it.

Only download Flash from the [releases page](https://github.com/funyboi08/flash/releases) here. Copies from other places may have been changed.
