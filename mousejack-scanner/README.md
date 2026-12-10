# MouseJack Scanner

A passive detection tool for vulnerable 2.4 GHz wireless HID dongles, built on an
ESP32 and an nRF24L01+ radio. It listens for the Enhanced ShockBurst (ESB) traffic
used by Logitech Unifying-class peripherals, validates captured frames by CRC, and
streams results to a live web dashboard.

**Detection only — this tool does not transmit.** It was built as a security research
project to understand the [MouseJack](https://www.bastille.net/research/vulnerabilities/mousejack/)
vulnerability class (Bastille Research, 2016) on hardware I own.

## How it works

The nRF24L01+ has no supported promiscuous mode, so the scanner uses the Goodspeed
(2011) technique: a 2-byte sync word with CRC disabled, brute-forcing the first
address byte to lock onto the start of real frames. Captured frames are then
re-validated in software against the ESB CRC-16 to separate genuine packets from
2.4 GHz noise.

Three phases:
1. **First-byte discovery** — sweep channels 2–80 across all 256 possible first
   address bytes, find the statistical outlier.
2. **Address refinement** — dwell per channel, reconstruct the full 5-byte address,
   CRC-validate, and lock when a valid address repeats.
3. **Passive monitoring** — stream CRC-valid frames to the dashboard over Wi-Fi.

## Hardware

| Component | Notes |
|---|---|
| ESP32-WROOM-32 | Main controller |
| nRF24L01+ PA/LNA | Radio, SMA antenna |
| MB102 power supply | Dedicated 3.3 V rail — the onboard regulator can't handle the PA/LNA current spikes |
| Breadboard + jumpers | |

### Wiring (SPI)

| nRF24L01+ | ESP32 |
|---|---|
| CE | GPIO 4 |
| CSN | GPIO 5 |
| SCK | GPIO 18 |
| MOSI | GPIO 23 |
| MISO | GPIO 19 |
| VCC | Dedicated 3.3 V |
| GND | Common ground |

## Setup

**Firmware** (`firmware/mousejack_toolkit.ino`)
1. Install the `RF24` library in the Arduino IDE.
2. Set `WIFI_SSID`, `WIFI_PASSWORD`, and `SERVER_IP` at the top of the sketch.
3. Flash to the ESP32.

**Server** (`server/server.py`)
```bash
pip install flask flask-socketio
python server.py
```
Then open `http://<SERVER_IP>:5000` in a browser.

## Status

Working: RF activity detection across channels 2–80, CRC validation, live dashboard,
power-stable hardware. A consistent address lock on a frequency-hopping Logitech
Unifying target was not reliably achieved — the device hops faster than a single
passive radio can reliably follow. See the writeup in `docs/` for the full analysis.

## Background

Built for CSIS 4010 (Computer Security), Nova Southeastern University, Fall 2026.

## References

- Bastille Research. (2016). *MouseJack.* https://www.bastille.net/research/vulnerabilities/mousejack/
- Goodspeed, T. (2011). *Promiscuity is the nRF24L01+'s duty.* https://travisgoodspeed.blogspot.com/2011/02/promiscuity-is-nrf24l01s-duty.html
- Nordic Semiconductor. *nRF24L01+ Product Specification.*

## License

MIT — see [LICENSE](LICENSE).
