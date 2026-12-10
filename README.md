# Ghostwave

Security research projects — embedded systems, wireless protocols, and the tooling
that goes with them.

## Projects

| Project | Summary | Stack |
|---|---|---|
| [MouseJack Scanner](mousejack-scanner/) | Passive detection tool for the MouseJack vulnerability class (Bastille Research, 2016) in unencrypted 2.4 GHz wireless HID dongles. Implements the Goodspeed promiscuous-sniffing technique on an nRF24L01+ with no supported promiscuous mode, validates captured frames against the ESB CRC-16 in software, and streams results to a live dashboard. | ESP32 (C++/Arduino), nRF24L01+, Python/Flask, Socket.IO |

### MouseJack Scanner

- Address discovery across 256 possible first bytes and 79 channels, with
  statistical-outlier detection to lock onto real traffic in RF noise
- Full 5-byte address reconstruction and CRC-16 validation in software, with no
  hardware promiscuous mode to rely on
- Live web dashboard over Wi-Fi, decoupled from the sniffing hardware
- Detection only by design — no transmit, no injection, no interference with
  target devices
- Built and tested on hardware I own, to study a publicly disclosed
  vulnerability class

Full build details, wiring, and setup are in the
[project README](mousejack-scanner/README.md).

## About

Coursework and independent research into RF protocol security, embedded
firmware, and the tooling that makes vulnerability classes observable rather
than theoretical.
