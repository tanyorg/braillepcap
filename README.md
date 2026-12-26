# BraillePcap

Terminal-based IPv4 traffic visualizer in Rust using Unicode Braille characters.

![Demo](./demo.gif)

## Features

- Real-time packet capture display on a 224x256 IPv4 grid (Excludes Class D/E multicast & reserved space)
- Support for pcap files and live interfaces
- Regional Internet Registry (RIR) traffic statistics
- `/16` detail view for inspecting traffic in a focused 4x4 block
- Live packet counters and activity updates in both the main and detail views
- Input validation for zoom targets and omitted IPv4 CIDR networks
- Reserved Class D/E and `0.0.0.0/8` networks are rejected for omitted ranges

## Requirements

- **Terminal Size**: Minimum **134 x 62** characters (**134 x 70** with `--net`).
  If the terminal is smaller, only a "Screen too small" message is shown.
- **Font**: Terminal font with Unicode Braille Patterns support (`U+2800`–`U+28FF`)

## Supported Platforms

Tested and confirmed working on:

- macOS (Apple Silicon)
- Ubuntu 24.04.4 LTS
- OpenBSD 7.9

## Prerequisites

### Ubuntu / Debian

Build dependencies for the `pcap` library:

```bash
sudo apt update
sudo apt install -y libpcap-dev pkg-config
cargo build --release
```

### OpenBSD

OpenBSD includes libpcap in its base system, but its version string format requires explicit version hints during Rust compilation:

```bash
LIBPCAP_VER=1.10.0 cargo build --release
```

## Options

| Option | Short | Description | Default |
| --- | --- | --- | --- |
| `--interface <INTERFACE>` | `-i` | Network interface for live capture | `en0` |
| `--read-file <FILE>` | `-r` | Read PCAP file or '-' for stdin | - |
| `--speed <SPEED>` | `-s` | Replay speed for PCAP file (0 = max speed) | `1.0` |
| `--hold-time <SECS>` | `-t` | Dot persistence duration in seconds | `0.5` |
| `--port <PORTS...>` | `-p` | Filter by port numbers (e.g., `-p 80 443`) | - |
| `--omit <CIDR...>` | `-o` | Exclude IP networks in CIDR notation | - |
| `--net <CIDR>` | - | Observe one IPv4 `/16`; each IPv4 address is one dot | - |
| `--buffer-size <MB>` | `-b` | Capture buffer size in MB for live capture | `8` |
| `--help` | `-h` | Print help information | - |
| `--version` | `-V` | Print version information | - |

## Filters

- **Source address**: Grid position, color, `--omit`, and `--net` all use the
  **source** IPv4 address of each packet.
- **Port**: `--port` matches the **destination** port of TCP and UDP packets only.
  Other protocols and non-first IP fragments are dropped while `--port` is set.
- **IPv4 only**: IPv6, ARP, and other non-IPv4 traffic is never shown or counted.
  Sources in Class D/E space (224.0.0.0 and above) are not shown either.
- **`--omit`** takes one or more space-separated CIDRs, for example
  `-o 10.0.0.0/8 192.168.0.0/16`.

## Usage

```bash
# Live capture
sudo cargo run --release -- -i en0

# Read pcap file
cargo run --release -- -r sample.pcap

# Observe 192.168.0.0/16, with one dot per IPv4 address
cargo run --release -- --net 192.168.0.0/16 -r sample.pcap
```

When `--net` is specified, the grid shows the third IPv4 octet vertically and
the fourth octet horizontally, so all 65,536 addresses in the selected `/16`
can be observed individually. The selected network must use a `/16` prefix.

### Detail View

Press `z` or `Z` in the main view to open the `/16` input screen. Enter the first
two IPv4 octets, for example `10.123` or `10.123/16`, and press `Enter`.
The detail view shows the selected `/16` area as a 4x4 grid of neighboring
`/16` networks with approximate per-network PPS values. The overlay is centered
in the terminal and updates while capture continues.

Invalid IPv4 values, unsupported CIDR prefixes, and reserved Class D/E or
`0.0.0.0/8` ranges are rejected with an error. Loopback (`127.0.0.0/8`) and
link-local (`169.254.0.0/16`) ranges remain available for inspection.
If the second octet is greater than 252, the 4x4 window is shifted to start at
column 252 so that it stays within 0-255. For example, `169.254` shows the
columns `252` through `255` of rows `169` through `172`.

When `--net` is specified, the detail input accepts an IPv4 address in `/32`
form, for example `192.168.60.0` or `192.168.60.0/32`. Each detail cell represents
four consecutive `/32` addresses, such as `192.168.60.0-3`, and the same 4x4
layout is used. The entered address must be inside the observed `/16` network.

## How to Read the Grid

- Vertical Axis (Y): First IPv4 Octet (0 – 223)
- Horizontal Axis (X): Second IPv4 Octet (0 – 255)
- Color Legend (Packet Frequency):
  - 🩵 Cyan: 1 – 5 packets
  - 🟩 Green: 6 – 20 packets
  - 🟨 Yellow (Bold): 21 – 100 packets
  - 🟥 Red (Bold): 101+ packets

## Keybindings

| Key | Action |
| --- | --- |
| `Space` | Pause / Resume the display (capture keeps running; packets are dropped while paused) |
| `r` | Clear screen & reset packet counters |
| `z` / `Z` | Open the `/16` detail view |
| `Enter` | Open the detail view for the entered address |
| `Esc` | Cancel input or return from the detail view (also resets the screen statistics) |
| `q` | Quit application |

While the zoom input or the detail view is open, the main view is not updated.
Returning to the main view starts from a cleared screen, with the dots, the RIR
summary, and the PPS counter reset, as with `r`.

## Status Indicators

The title bar shows the state of the capture thread:

- `[PAUSED]`: the display is paused with `Space`.
- `[FINISHED]`: the PCAP file was read to the end. The last dots fade out after the
  hold time. Press `r` to clear the screen or `q` to quit.
- `[CAPTURE STOPPED]`: the capture thread stopped with an error, for example when
  the interface goes down. The reason is shown on the line below the status line,
  and the PPS counter is reset to 0.

## Technical Note: Braille Grid & Color Representation

Due to terminal emulator specifications, **each character cell supports only a single foreground color**, whereas one Braille character contains an **8-dot grid (2x4)**.

To balance spatial density with attribute visualization:

- **Dots (Position):** Each of the 8 dots independently indicates whether traffic was seen in its corresponding IPv4 subrange within the current hold window.
- **Color (Intensity):** The color of the character cell represents a **relative activity score** for that 2x4 cell, based on how many packet hits occurred in the current hold window. It is intentionally **not an exact per-/24 PPS measurement** for any individual dot or subnet.

In other words, a red cell means the cell was significantly more active than a cyan cell in the current viewing window, but it does not mean the underlying /24 is generating a precise PPS value. For exact traffic rate information, use the global PPS counter in the status line.

The status-line PPS counts only IPv4 packets that pass the active filters
(`--port`, `--omit`, `--net`) and are not in Class D/E space. Non-IPv4 traffic
such as IPv6 or ARP is not counted. Live capture and PCAP replay use the same
definition, so PPS matches the dots, the RIR summary, and the detail view. The
position, color, `--omit`, and `--net` all use the source IPv4 address, while
`--port` matches the destination port.

The detail view displays per-network PPS values from an independent one-second
accumulator. During PCAP replay, the first second boundary after opening the
detail view is discarded so that the first displayed value always represents a
complete second. The global PPS and RIR summary are updated in batches to keep
CPU usage low during high-volume captures. Recent activity is maintained in
fixed 100ms counter buckets instead of per-packet timestamps, reducing memory
use and avoiding large periodic cleanup operations.

### RIR Summary

The RIR summary is an approximation. Each packet is attributed by the **first octet
of its source address** using a fixed table, and unlisted `/8` blocks default to
ARIN. Some `/8` blocks are shared between registries, so individual addresses may be
attributed to the wrong one.

Special-purpose ranges are not separated, except `10.0.0.0/8` (Private), `127.0.0.0/8`
(Loopback), and the Class D/E space. For example, `172.16.0.0/12`, `192.168.0.0/16`,
`169.254.0.0/16`, and `100.64.0.0/10` are attributed by their first octet and usually
appear as ARIN. With `--net`, the first octet is fixed, so the summary shows a single
registry and carries no information.

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
