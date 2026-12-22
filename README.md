# TailChaser Monitor

`tx-mon` is a receive-only C terminal monitor for **one SvxReflector talkgroup**.
It decodes Opus and measures each transmission under the callsign the reflector
announces. Only matching talkers appear in the node table and event log. Nodes
appear when heard, newest first. No sound card, speaker or microphone is needed.

[![Live RMS and peak meters, node levels and clipping alerts as ON0GRC and ON0BRK alternate on TG 8](recordings/tx-mon-tg8.gif)](recordings/tx-mon-tg8.mp4?raw=true)

Recorded on TG 8 with `./tx-mon 8 'ON0*'`. The replay skips long pauses and
shows the terminal without radio audio.

[1080p video (1:56)](recordings/tx-mon-tg8.mp4?raw=true) ·
[Offline HTML replay](recordings/tx-mon-tg8.html?raw=true) ·
[Asciinema recording](recordings/tx-mon-tg8.cast?raw=true)

## Build and try it

On Debian or Raspberry Pi OS, install the build dependencies and run the offline demo.

```sh
sudo apt install build-essential pkg-config libncurses-dev libopus-dev libssl-dev
make
./tx-mon --demo 8 'ON0*'
```

On Arch Linux the packages are `base-devel pkgconf ncurses opus openssl`.
The build uses C11, ncursesw, libopus and OpenSSL 3 or newer. The demo sends
synthetic speech-like sounds, silence, overload, tones, noise and packet loss
through the analyzer locally. It never connects to a reflector.

## Connect

Use a dedicated monitor callsign. An active repeater and a monitor cannot both
log in under the same callsign. Run setup once, then choose a TG and filter
each time you start the monitor.

```sh
./tx-mon --config
./tx-mon 8 'ON0*'
```

Enter the reflector hostname or IP (or `srv:example.org` for DNS SRV), port
and monitor callsign. Press Enter to accept a value in brackets.

* **1 — Certificate** is the default. Provide a contact email if required by
  the sysop and choose where to keep the key and certificate. Setup submits a
  signing request and checks every 30 seconds until the sysop signs it. It then
  saves the certificate and verifies login without joining a talkgroup.
  Ctrl+C stops waiting. Run `./tx-mon --config` again and accept the saved
  values to resume with the same key and request. If the reflector rejects the
  email address, correct it in setup to update the request with the same key.
* **2 — Password over TLS** and **3 — Legacy v2 password** hide the password
  as you type. Setup saves the settings and exits. Login happens when you
  start the monitor. Legacy v2 sends unencrypted audio and control traffic.

Setup writes `$XDG_CONFIG_HOME/tx-mon.conf` (normally `~/.config/tx-mon.conf`)
with mode 0600. Passwords are stored in that file. Keep it private. Run setup
again to edit settings. For a separate profile, use `./tx-mon --config monitor.conf`
and then `./tx-mon -c monitor.conf 8 'ON0*'`. For manual configuration, see
[`tx-mon.conf.example`](tx-mon.conf.example). Without an explicit path the
monitor falls back to `/etc/tx-mon.conf` if there is no user configuration.

Use `make install PREFIX="$HOME/.local"` to install the executable in
`~/.local/bin`, or keep running `./tx-mon` from the build directory.

```sh
tx-mon 1745                         # every talker on TG 1745
tx-mon 1745 'ON0*'                  # only callsigns beginning with ON0
tx-mon 1745 'ON0???-R'              # ? matches one character
tx-mon -l tg8.log --ceiling -3 8 'ON0*'
tx-mon --plain -c monitor.conf 8    # events to stdout instead of curses
```

Quote globs to prevent shell expansion. Matching is case-insensitive and uses
the full announced callsign, including any bridge alias. The selected TG stays
fixed across reconnects. Both TCP and UDP to the reflector port must be reachable.

Protocol 3 uses TLS and encrypted UDP. On first connection the monitor stores the
reflector's CA bundle in its PKI directory and verifies the server name. For
independent verification, obtain `ca-bundle.crt` from the sysop and place it there
before connecting. A new CA offered later goes to `ca-bundle.crt.offered` for
review. The pinned CA remains in use. The default directory is
`~/.local/state/tx-mon/CALLSIGN`. Set `pki_dir` to use another directory.

The client keeps the key, request and certificate as `CALLSIGN.key`,
`CALLSIGN.csr` and `CALLSIGN.crt`. If you already have an identity for this
monitor, point setup at its directory. Keep credentials out of git.

## Terminal controls

The log has focus at startup. Resizing keeps monitoring active. The minimum
size is 62 columns by 14 lines. Wider screens add a meter to each node row.

| Key | Action |
| --- | --- |
| Up / Down or `k` / `j` | Scroll the selected pane |
| PgUp / PgDn | Move by a page |
| Home / End or `g` / `G` | Go to the first or last entries. End resumes live log following. |
| Space | Hold the log or resume following |
| Tab | Switch between the events and node panes |
| `?` | Show or hide key and meter help |
| `q` | Quit |

While reading older events, the meters, counters and optional file log continue.
The terminal keeps 4,096 events and up to 4,096 recently heard callsigns in memory.
`-l PATH` appends local timestamps, TG, callsign, alerts and PTT summaries to a
text file and flushes every entry. No audio is recorded.

## Reading the meters

The top meters have fast attack, a 200 ms release and a one-second peak mark.
The table keeps the most recent PTT after release. All levels are in dBFS,
measured on decoded 16 kHz mono samples before gain or limiting.

| Field | Meaning |
| --- | --- |
| AVG | RMS over all audio received from this callsign during the session, weighted by sample count |
| RMS | RMS of the current or last PTT, including silence |
| PEAK | Highest absolute sample level in that PTT |
| CEIL | Number of 20 ms blocks reaching the warning level, including a final partial block. The default is −1 dBFS. |
| CLIP | Total samples from this node at or above 32000/32768 in magnitude (about −0.21 dBFS) during this session |
| PTT / N/V | Number of transmissions and number with no detected voice for that callsign |

CLIP uses TailChaser's input overload threshold. Opus can move peaks just
below or above full scale, so the count indicates clipping risk. It cannot
prove that a transmitter clipped before encoding. A signal can cross the
warning ceiling without reaching the clip threshold.

The header totals CLIP samples across all matching nodes. The node column
keeps its count across transmissions. The CLIP state and the END log line
refer to the current or most recent PTT. A ceiling crossing and a clip each
raise one alert per PTT, and counting continues after the first alert.

The event log marks sustained tones (300 ms), speech-band silence (1 s below
−60 dBFS), UDP sequence gaps and invalid Opus packets. TailChaser's speech
detector looks for at least 100 ms of changing, pitched speech within a second.
A completed PTT without detected speech gets a **NO VOICE** event with a
silence, noise or tone estimate. Short or weak words can be missed.
**NO AUDIO** means no packet decoded. **PARTIAL** marks interruptions, gaps
or decode failures. These two cases are excluded from the no-voice count.

## Verification and credits

`make test` uses Python 3 and the C tests to exercise setup, the filter, audio
calculations, PTT boundaries, event ring, file output and command-line validation
offline. `make interop` uses the test reflector in `../TailChaser` and the
OpenSSL command line over loopback. It includes a full 30-second approval
retry and checks that setup never joins a TG. Set `TAILCHASER` for a different checkout.

The receiver follows the SvxReflector protocol used by TailChaser and
SvxLink-Bridge. The speech detector, PKI, TLS, UDP encryption, DNS SRV and
wire helpers in `src/tc/` come from
[TailChaser at d18734d](https://github.com/Guru-RF/TailChaser/tree/d18734d91e49c8f0c642d0dac0f4bd4ff30e1eea).
See [AUTHORS](AUTHORS) for the original credits and monitor adaptations.

## License

TailChaser Monitor is free software. You can redistribute it and modify it
under the [GNU General Public License](LICENSE), version 3 or any later
version (`GPL-3.0-or-later`). It comes without warranty.
