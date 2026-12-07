# SIPX

SIPX is a command-line console for inspecting SIP/RTP traffic and building test packets in an authorized lab. It runs in an interactive shell or as one-shot commands.

## Requirements

- Python 3.11 or newer
- Windows PowerShell for the commands below
- [Npcap](https://npcap.com/) for local live capture on Windows
- Git to clone the repository

Use the tool only on systems and networks where you have permission to test.

## Install

Replace `<REPOSITORY_URL>` with the URL of your GitHub repository:

```powershell
git clone <REPOSITORY_URL> sipx
cd sipx
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process Bypass` in that PowerShell window and activate `.venv` again.

Create your local configuration:

```powershell
Copy-Item sipx.example.json sipx.json
notepad sipx.json
python sipx.py --version
```

Set `lab.host`, `lab.domain`, and `lab.user` in `sipx.json` to your authorized PBX and account. Keep `lab.port` at `5060` unless your lab uses another port. SIPX asks for a Digest password only when a command needs it; do not put passwords in the repository. SIPX never reads passwords from documents, PDF files, or the PBX filesystem.

For example, the `lab` section can look like this with documentation-only values. Replace them with your own lab values:

```json
{
  "lab": {
    "host": "192.0.2.10",
    "port": 5060,
    "domain": "pbx.example.test",
    "user": "alice"
  }
}
```

## Authentication

`--user` is the SIP identity used in `From` and as the default Digest username. It is not a `user:password` pair. Pass the password with one of:

```powershell
python sipx.py methods --user alice --auth alice:secret --safe
python sipx.py methods --user alice --password secret --safe
"secret" | python sipx.py methods --user alice --password-stdin --safe
$env:SIPX_PASSWORD = "secret"; python sipx.py methods --user alice --safe
```

Source order: `--auth`/`--password`, `--password-stdin`, `SIPX_PASSWORD`, `accounts.<user>.password` in `sipx.json`, then an interactive prompt. Use `--no-auth` to skip authentication entirely. `--auth` may name a different account than `--user`, which is useful when the `From` identity and the Digest account differ.

## Interactive shell

Start the console with `python sipx.py`. Commands after the `sipx>` prompt are typed **inside SIPX**, not in PowerShell:

```text
sipx> help
sipx> interfaces
sipx> methods --user YOUR_USER --safe
sipx> extensions --extensions 100-110 --user YOUR_USER --auth YOUR_USER
sipx> sniff --iface "YOUR_ADAPTER" --timeout 30 --save captures\session.pcap
sipx> dialogs
sipx> interact
```

`extensions` uses `INVITE` by default and sends `CANCEL` after `--ring-wait`
seconds (default 2), so each extension rings briefly. Add `--method OPTIONS` for
a quiet scan that does not ring.

Use `interfaces` to find the adapter carrying your lab traffic. After `sniff` finishes, `dialogs` lists captured calls and registrations. `interact` lets you select an exchange and then choose an action from its menu. Menu numbers depend on the selected exchange. For a registered `REGISTER` exchange, the **Build Hashcat digest hash** action can export a mode 11400 record.

Type `exit` to leave the shell.

In the authorized exercise, `methods --user YOUR_USER --yes` also probes methods that may have side effects. The `--safe` example above is the smaller first check.

## One-shot examples

Run these from PowerShell after editing `sipx.json`. Replace placeholder values before use:

```powershell
python sipx.py methods --user YOUR_USER --safe
python sipx.py extensions --extensions 100-110 --user YOUR_USER --auth YOUR_USER
python sipx.py extensions --extensions 100-110 --user YOUR_USER --method OPTIONS
python sipx.py sniff --iface "YOUR_ADAPTER" --timeout 30 --save captures\session.pcap
python sipx.py --pcap captures\session.pcap dialogs
python sipx.py --pcap captures\session.pcap hashcat --out captures\digest.hash
python sipx.py invite --ext 102 --from-user YOUR_USER --from-display "Demo Caller" --dry-run --no-auth
python sipx.py digest-leak --host 192.0.2.20 --ext 102 --realm pbx.example.test --dry-run
python sipx.py rtp --target 192.0.2.20:4000 --tone 1000 --duration 5 --dry-run
```

`--pcap` is a global option and must appear before the command. `--dry-run` builds a report without sending the SIP or RTP packets. The Hashcat export needs a captured Digest challenge and authenticated request; SIPX supports MD5 and MD5-sess records for mode 11400. The exported record contains challenge/response values, not the plaintext password. [Hashcat](https://hashcat.net/hashcat/) is a separate download.

To try an exported record with Hashcat, download Hashcat and a wordlist separately. Copy `digest.hash` and `wordlist.txt` next to `hashcat.exe`, then run in that directory:

```powershell
.\hashcat.exe -m 11400 -a 0 .\digest.hash .\wordlist.txt
```

## Hashcat alternative

`digest-crack` (aliases `digest_crack` and `crack`) checks a `$sip$` record against a local wordlist without Hashcat. It is fully offline and needs no target host:

```powershell
python sipx.py digest-crack --hash captures\digest.hash --wordlist wordlist.txt
python sipx.py digest-crack --hash '$sip$*...' --wordlist wordlist.txt --out captures\found.txt
python sipx.py digest-crack --hash captures\digest.hash --wordlist wordlist.txt --json
```

`--hash` accepts a file or one literal `$sip$` line, including a `hashcat --show` line. `--wordlist` is required. `--out` writes recovered `user:password` pairs, and `--max-candidates N` limits a quick check. The command supports the same mode 11400 cases as the exporter: `MD5` and `MD5-sess`, with no `qop` or `qop=auth`.

Python is convenient for small lists; Hashcat with rules or masks is much faster for large dictionaries. Both use the same `$sip$` format. The interactive main menu offers the command as item **16**, and `interact` adds a standalone **Crack a Hashcat $sip$ hash with a wordlist** action.

For all commands and flags, run `python sipx.py --help` or `python sipx.py <command> --help`.

## RTP injection

`rtp` sends a raw RTP stream to a target without SIP signaling. The source can
be a generated tone, an uncompressed G.711 WAV file, DTMF telephone events, a
captured RTP stream, or silence:

```powershell
python sipx.py rtp --target 192.0.2.20:4000 --tone 1000 --duration 5
python sipx.py rtp --target 192.0.2.20:4000 --wav tone.wav
python sipx.py rtp --target 192.0.2.20:4000 --dtmf 1234 --duration 5
python sipx.py --pcap captures\session.pcapng rtp --stream 1 --target 192.0.2.20:4000
```

`--spoof-stream N` reuses the source IP:port, SSRC, and RTP position of a
captured active stream. The destination is taken from that stream, so do not
combine it with `--target`. By default the forged packets go through the Npcap
loopback device, which is useful when the receiver is on this computer:

```powershell
python sipx.py --pcap captures\session.pcapng rtp --spoof-stream 1 --tone 1000 --duration 5
```

For a remote receiver, select the routed Npcap adapter. The adapter must match
the route to the captured destination:

```powershell
python sipx.py --pcap captures\session.pcapng rtp --spoof-stream 1 --inject-iface "YOUR_ADAPTER" --tone 1000 --duration 5
```

`--live-ref` captures the current RTP from the active call just before
injection instead of using the last packet in the stored capture. It uses the
previous `sniff --iface` adapter unless `--live-iface` is given:

```powershell
python sipx.py --pcap captures\session.pcapng rtp --spoof-stream 1 --live-ref --live-iface "YOUR_ADAPTER" --tone 1000 --duration 5
```

Injection reuses the captured SSRC and estimates sequence/timestamp from the
last audio packet and elapsed time. The original sender is still transmitting,
so packets may collide or be ignored, and SIPX cannot confirm delivery or
playback. The call must still be active, and the stream must be 20 ms G.711
(PCMU or PCMA). Npcap is required; DTMF and `--fast` are not available with
`--spoof-stream`.

In the interactive `interact` menu, **Send RTP to a selected stream
destination** offers the same three delivery modes: regular UDP, Npcap loopback,
and Npcap network interface, plus a captured/WAV/tone/silence source.

## Active tests

`digest-leak` calls a phone directly and waits for the callee to hang up. It
answers the phone's `BYE` with `407 Proxy Authentication Required` and records
the authenticated `BYE` retry. If the phone returns a usable Digest, SIPX
prints a Hashcat mode 11400 line:

```powershell
python sipx.py digest-leak --host 192.0.2.20 --ext 102 --realm pbx.example.test --wait 60 --yes
python sipx.py digest-leak --host 192.0.2.20 --ext 102 --realm pbx.example.test --wait 60 --yes --hashcat-out captures\leak.hash --pcap-out captures\leak.pcap
```

The test rings the phone and changes call state; use `--dry-run` to preview the
`INVITE`. The phone must be reachable directly. Behind a PBX or NAT the direct
`INVITE` may not be answered and the result is `INCONCLUSIVE`. Results are
`VULNERABLE`, `NOT VULNERABLE`, `INCONCLUSIVE`, or `UNSUPPORTED DIGEST`.

Extension enumeration with the default `INVITE` is also active: each candidate
rings briefly, and SIPX sends `CANCEL` after `--ring-wait` seconds. Use
`--method OPTIONS` when the phones must not ring. `200 OK` means available,
`180`/`183` means ringing, `401`/`407` usually means authentication is required,
and `404` or timeout is treated as absent. Some PBXs challenge every INVITE
before routing, so authenticate to distinguish existing extensions.

## Files and local data

- `sipx.example.json` is a template. Your `sipx.json` stays local.
- `captures/` is for your own PCAP, WAV, and Digest output. Its contents are ignored by Git.
- Remote capture is optional. It requires SSH access to the PBX, `tcpdump` there, and PuTTY `plink.exe` on Windows. Supply your own SSH key; none is included.
