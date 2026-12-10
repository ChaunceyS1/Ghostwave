// ================================================================
// MouseJack Scanner — ESP32 + nRF24L01+ PA/LNA
//
// Detects vulnerable unencrypted 2.4GHz wireless HID dongles
// (Logitech Unifying / MouseJack-class) by passively sniffing the
// band and fingerprinting device addresses. Detection only — does
// not transmit. Use only on devices you own or may test.
// ================================================================

#include <SPI.h>
#include <RF24.h>
#include <WiFi.h>
#include <HTTPClient.h>

// ── CONFIGURE THESE ──────────────────────────────────────────────
const char* WIFI_SSID     = "YOUR_WIFI_SSID";
const char* WIFI_PASSWORD = "YOUR_WIFI_PASSWORD";
const char* SERVER_IP     = "YOUR_SERVER_IP";   // your computer's IP
const int   SERVER_PORT   = 5000;
// ─────────────────────────────────────────────────────────────────

#define CE_PIN  4
#define CSN_PIN 5

RF24 radio(CE_PIN, CSN_PIN);

String server_url;

// Packet buffer
uint8_t buf[32];

// Stats
unsigned long packets_seen   = 0;
unsigned long last_flush     = 0;
unsigned long last_post_time = 0;   // last time ANY POST went out — drives heartbeat

// Log buffer — fixed char array, no heap allocation, no fragmentation.
static char  log_buf[320];
static int   log_len = 0;

// Target device
uint8_t target_addr[5] = {0};
bool    target_locked   = false;
uint8_t target_channel  = 0;

// Phase 1: brute-force first-byte state
uint16_t addr_hits[256]   = {0};
uint32_t scan_rounds      = 0;

// Phase 1.5: full-address refinement
// After Phase 1 locks a first byte, we do REFINE_ROUNDS more passes,
// tracking complete 5-byte addresses per channel in a small table.
// The address that repeats the most is the real device.
#define MAX_CANDIDATES   48

struct FullAddrCandidate {
  uint8_t  addr[5];
  uint8_t  ch;
  uint8_t  count;
};

static FullAddrCandidate full_cands[MAX_CANDIDATES];
static uint8_t  num_full_cands  = 0;
static bool     addr_refining   = false;
static uint8_t  refine_rounds   = 0;   // now counts full 79-channel passes
static uint8_t  refine_fb       = 0;   // winning first byte from Phase 1 (log only)
static uint8_t  refine_ch       = 2;   // channel currently being dwelt on
static uint8_t  camp_count      = 0;   // dwell cycles spent camping on a hot channel
static bool     rate_1mbps      = false;  // alternates each pass: 2Mbps vs 1Mbps
#define REFINE_DWELL_MS  200            // time to park on each channel

// ================================================================
// SETUP
// ================================================================
void setup() {
  Serial.begin(115200);
  delay(500);
  Serial.println("\n=== MouseJack Toolkit — ESP32 ===");

  server_url = "http://" + String(SERVER_IP) + ":" + String(SERVER_PORT);

  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  Serial.print("WiFi connecting");
  while (WiFi.status() != WL_CONNECTED) { delay(500); Serial.print("."); }
  Serial.println(" OK: " + WiFi.localIP().toString());

  if (!radio.begin()) {
    Serial.println("FATAL: nRF24 not found — check wiring");
    while (1);
  }

  beginSniff();
  Serial.println("Scanning channels 2-80 for HID traffic...\n");

  char ip_msg[64];
  snprintf(ip_msg, sizeof(ip_msg), "ESP32 online. IP=%s", WiFi.localIP().toString().c_str());
  sendHTTP("INFO", ip_msg);
}

// ================================================================
// nRF24 MODE SWITCHES
// ================================================================
void beginSniff() {
  radio.stopListening();
  radio.setAutoAck(false);
  radio.disableCRC();
  radio.setDataRate(RF24_2MBPS);
  radio.setPayloadSize(32);
  radio.setAddressWidth(2);
  radio.openReadingPipe(0, (uint64_t)0xAAAA);
  radio.openReadingPipe(1, (uint64_t)0x5555);
  radio.startListening();
}

// Promiscuous sync on {preamble, firstByte}. The brute-forced first address
// byte is what lets the radio lock to the START of a real frame — a generic
// 0xAAAA/0x5555 sync is two full preamble bytes, which only ever occurs in
// noise, never at the head of a genuine packet. Both preamble polarities are
// opened since it depends on the address MSB.
void beginPromiscuous(uint8_t fb, bool oneMbps) {
  radio.stopListening();
  radio.setAutoAck(false);
  radio.disableCRC();
  radio.setPayloadSize(32);
  radio.setDataRate(oneMbps ? RF24_1MBPS : RF24_2MBPS);
  radio.setAddressWidth(2);
  radio.openReadingPipe(0, (uint64_t)(((uint16_t)0xAA << 8) | fb));
  radio.openReadingPipe(1, (uint64_t)(((uint16_t)0x55 << 8) | fb));
  radio.startListening();
}

// ================================================================
// HTTP — zero heap allocation in the POST path
// ================================================================
void sendHTTP(const char* type, const char* data) {
  if (WiFi.status() != WL_CONNECTED) return;

  static char jbuf[700];

  int pos = snprintf(jbuf, sizeof(jbuf), "{\"type\":\"%s\",\"data\":\"", type);
  for (const char* p = data; *p && pos < (int)sizeof(jbuf) - 5; p++) {
    char c = *p;
    if      (c == '\n') { jbuf[pos++] = '\\'; jbuf[pos++] = 'n';  }
    else if (c == '"')  { jbuf[pos++] = '\\'; jbuf[pos++] = '"';  }
    else if (c == '\\') { jbuf[pos++] = '\\'; jbuf[pos++] = '\\'; }
    else                { jbuf[pos++] = c; }
  }
  jbuf[pos++] = '"'; jbuf[pos++] = '}'; jbuf[pos] = '\0';

  if (pos < 10) { Serial.println("[sendHTTP] empty body — skip"); return; }

  HTTPClient http;
  http.begin(server_url + "/log");
  http.addHeader("Content-Type", "application/json");
  http.setTimeout(3000);
  int rc = http.POST((uint8_t*)jbuf, pos);
  Serial.printf("[POST] %s → %d\n", type, rc);
  http.end();
  last_post_time = millis();
}

void sendHTTP(String type, String data) {
  sendHTTP(type.c_str(), data.c_str());
}

// ================================================================
// PHASE 1.5 HELPERS — full-address candidate table
// ================================================================

// Reject "addresses" that are clearly RF noise rather than a real device.
// Preamble sync on noise produces bytes drawn from the 0x00/0xFF/0x55/0xAA
// set, or an address with too few distinct byte values.
bool isJunkAddr(const uint8_t* a) {
  uint8_t distinct = 0;
  for (int i = 0; i < 5; i++) {
    bool seen = false;
    for (int j = 0; j < i; j++) if (a[j] == a[i]) { seen = true; break; }
    if (!seen) distinct++;
  }
  if (distinct < 4) return true;               // real addrs rarely repeat a byte
  // Reject any byte value appearing 3+ times (e.g. 50:04:50:50:11 = noise)
  for (int i = 0; i < 5; i++) {
    uint8_t c = 0;
    for (int j = 0; j < 5; j++) if (a[j] == a[i]) c++;
    if (c >= 3) return true;
  }
  bool allPreamble = true;
  for (int i = 0; i < 5; i++)
    if (a[i]!=0x00 && a[i]!=0xFF && a[i]!=0x55 && a[i]!=0xAA) { allPreamble = false; break; }
  return allPreamble;                          // every byte a preamble pattern
}

// Return index in full_cands matching addr+ch, or add new entry.
// If table is full, evict the entry with the lowest count.
int findOrAddFullAddr(const uint8_t* addr, uint8_t ch) {
  for (int i = 0; i < num_full_cands; i++) {
    if (full_cands[i].ch == ch && memcmp(full_cands[i].addr, addr, 5) == 0)
      return i;
  }
  int slot;
  if (num_full_cands < MAX_CANDIDATES) {
    slot = num_full_cands++;
  } else {
    // Evict lowest-count entry
    slot = 0;
    for (int i = 1; i < MAX_CANDIDATES; i++)
      if (full_cands[i].count < full_cands[slot].count) slot = i;
    // Keep high-count entries — if the worst is already ≥ 3, the table
    // is dense with real candidates; just overwrite the slot.
  }
  memcpy(full_cands[slot].addr, addr, 5);
  full_cands[slot].ch    = ch;
  full_cands[slot].count = 0;
  return slot;
}

// ================================================================
// ESB CRC-16 VALIDATION (promiscuous detection)
//
// Real Enhanced ShockBurst frames carry a 16-bit CRC (CCITT, poly
// 0x1021, init 0xFFFF) computed over address + 9-bit PCF + payload.
// In promiscuous mode we recompute it over the captured bitstream and
// compare to the trailing CRC. Only a real, correctly-aligned frame
// passes — RF noise cannot fake a valid CRC — and a pass also confirms
// buf[0..4] is the device's true, correctly-aligned address. This is
// the key to telling a real HID dongle from 2.4GHz interference.
// ================================================================
static uint16_t esbCrcUpdate(uint16_t crc, uint8_t b, uint8_t bits) {
  for (uint8_t i = 0; i < bits; i++) {
    uint8_t bit = (b & 0x80) ? 1 : 0;
    b <<= 1;
    uint8_t top = (crc >> 15) & 1;
    crc <<= 1;
    if (top ^ bit) crc ^= 0x1021;
  }
  return crc;
}

static bool validateESBat(const uint8_t* p, uint8_t avail) {
  uint8_t payload_length = p[5] >> 2;              // top 6 bits of the PCF
  if (payload_length < 1 || payload_length > 22) return false;
  if ((uint8_t)(8 + payload_length) >= avail)     return false;  // stay in buffer

  uint16_t crc = 0xFFFF;
  for (uint8_t i = 0; i < 5; i++) crc = esbCrcUpdate(crc, p[i], 8);  // address
  crc = esbCrcUpdate(crc, p[5], 8);                // PCF: 8 bits
  crc = esbCrcUpdate(crc, p[6], 1);                // PCF: 9th bit
  for (uint8_t i = 0; i < payload_length; i++) {   // payload (shifted 1 bit)
    uint8_t b = (uint8_t)((p[6 + i] << 1) | (p[7 + i] >> 7));
    crc = esbCrcUpdate(crc, b, 8);
  }
  uint8_t idx = 6 + payload_length;                // trailing 16-bit CRC
  uint16_t crc_given = (uint16_t)(((p[idx] << 1) | (p[idx + 1] >> 7)) << 8);
  crc_given |= (uint8_t)((p[idx + 1] << 1) | (p[idx + 2] >> 7));
  return crc == crc_given;
}

// The promiscuous sync can land at any bit position in the stream, so the
// real frame rarely starts at byte 0 of the capture. Slide across bit
// offsets until the CRC checks out — that offset is the true frame start.
// On success esb_frame holds the correctly-aligned frame (addr = [0..4]).
static uint8_t esb_frame[32];
static uint8_t rebuilt[32];   // frame with the synced first address byte restored

bool findESBFrame(const uint8_t* raw) {
  for (uint8_t off = 0; off <= 23; off++) {
    uint8_t byteOff = off >> 3, bitOff = off & 7;
    uint8_t n = 32 - byteOff;
    if (bitOff == 0) {
      memcpy(esb_frame, raw + byteOff, n);
    } else {
      for (uint8_t i = 0; i < n - 1; i++)
        esb_frame[i] = (uint8_t)((raw[byteOff + i] << bitOff) |
                                 (raw[byteOff + i + 1] >> (8 - bitOff)));
      esb_frame[n - 1] = (uint8_t)(raw[byteOff + n - 1] << bitOff);
    }
    if (validateESBat(esb_frame, n)) return true;
  }
  return false;
}

// ================================================================
// BRUTE-FORCE ADDRESS BYTE SCANNER
//
// Phase 1  — first-byte brute-force (unchanged logic, 5+ rounds)
// Phase 1.5— full-address refinement on the winning first byte
// Phase 2  — promiscuous sniff on the confirmed real address
// ================================================================
void scanAllChannels() {

  // ── Phase 1.5: refining full address ─────────────────────────
  if (addr_refining) {
    // Park on ONE channel per call for REFINE_DWELL_MS (120ms) — long enough
    // to catch several of the mouse's ~8ms keep-alive frames if this is the
    // right channel. Lock the instant any address repeats 4+ times. Noise
    // never repeats consistently; a real device does.
    if (refine_ch > 80) {
      refine_ch = 2;
      refine_rounds++;          // one full 79-channel pass completed
      rate_1mbps = !rate_1mbps; // alternate 2Mbps / 1Mbps between passes

      int best_i = -1; uint8_t best_c = 0;
      for (int i = 0; i < num_full_cands; i++)
        if (full_cands[i].count > best_c) { best_c = full_cands[i].count; best_i = i; }
      static char rpt[128];
      if (best_i >= 0)
        snprintf(rpt, sizeof(rpt),
          "REFINE pass=%d @%s best=%02x:%02x:%02x:%02x:%02x ch=%d hits=%d",
          refine_rounds, rate_1mbps ? "2Mbps" : "1Mbps",
          full_cands[best_i].addr[0], full_cands[best_i].addr[1],
          full_cands[best_i].addr[2], full_cands[best_i].addr[3],
          full_cands[best_i].addr[4], full_cands[best_i].ch, best_c);
      else
        snprintf(rpt, sizeof(rpt), "REFINE pass=%d @%s no candidates yet",
                 refine_rounds, rate_1mbps ? "2Mbps" : "1Mbps");
      Serial.println(rpt);
      sendHTTP("SCAN", rpt);

      if (refine_rounds >= 5) {
        // No lock after 5 full dwell passes — restart Phase 1
        addr_refining = false;
        scan_rounds   = 0;
        memset(addr_hits, 0, sizeof(addr_hits));
        sendHTTP("INFO", "REFINE no winner — restarting Phase 1 (wiggle mouse!)");
      }
      return;
    }

    beginPromiscuous(refine_fb, rate_1mbps);
    radio.setChannel(refine_ch);

    unsigned long t0 = millis();
    uint8_t dwellHits = 0;
    while (millis() - t0 < REFINE_DWELL_MS) {
      while (radio.available()) {
        radio.read(buf, 32);
        packets_seen++;
        // Sync consumed {preamble, addr0}, so buf[0] is address byte 1.
        // Restore addr0 to get the real frame layout, then CRC-check it.
        rebuilt[0] = refine_fb;
        memcpy(rebuilt + 1, buf, 31);
        if (!validateESBat(rebuilt, 32)) continue;
        dwellHits++;
        int idx = findOrAddFullAddr(rebuilt, refine_ch);
        if (idx >= 0) {
          full_cands[idx].count++;
          if (full_cands[idx].count >= 2) {   // 2 CRC-valid repeats = real device
            memcpy(target_addr, full_cands[idx].addr, 5);
            target_channel   = refine_ch;
            target_locked    = true;
            addr_refining    = false;

            static char msg[128];
            snprintf(msg, sizeof(msg),
              "ADDR_LOCKED %02x:%02x:%02x:%02x:%02x CH:%d (CRC-validated)",
              target_addr[0], target_addr[1], target_addr[2],
              target_addr[3], target_addr[4], target_channel);
            Serial.printf(">>> %s\n", msg);
            sendHTTP("INFO", msg);
            beginPromiscuous(target_addr[0], rate_1mbps);
            return;
          }
        }
      }
      yield();
    }

    // Saw a real-looking address on this channel? Camp here (don't hop) to
    // rack up repeats before the device hops away — up to ~2s per channel.
    if (dwellHits > 0 && camp_count < 10) {
      if (camp_count == 0) {
        // Just found real-looking traffic here — report the best candidate
        int bi = -1; uint8_t bc = 0;
        for (int i = 0; i < num_full_cands; i++)
          if (full_cands[i].ch == refine_ch && full_cands[i].count > bc) {
            bc = full_cands[i].count; bi = i;
          }
        static char cm[128];
        if (bi >= 0)
          snprintf(cm, sizeof(cm),
            "CAMP ch=%d dwellHits=%d best=%02x:%02x:%02x:%02x:%02x cnt=%d",
            refine_ch, dwellHits,
            full_cands[bi].addr[0], full_cands[bi].addr[1], full_cands[bi].addr[2],
            full_cands[bi].addr[3], full_cands[bi].addr[4], bc);
        else
          snprintf(cm, sizeof(cm), "CAMP ch=%d dwellHits=%d (junk only)", refine_ch, dwellHits);
        Serial.println(cm);
        sendHTTP("SCAN", cm);
      }
      camp_count++;
      return;            // stay on the same refine_ch next call
    }
    // New channel = clean slate, so noise from other channels can't crowd the
    // table and evict a real device sitting at count 1.
    camp_count     = 0;
    num_full_cands = 0;
    refine_ch++;
    return;
  }

  // ── Phase 1: brute-force first-byte scan ─────────────────────
  if (!target_locked) {
    for (int fb = 0; fb < 256; fb++) {
      uint8_t  preamble  = (fb & 0x80) ? 0x55 : 0xAA;
      uint16_t pipe0     = ((uint16_t)preamble      << 8) | (uint8_t)fb;
      uint16_t pipe1     = ((uint16_t)(preamble^0xFF)<< 8) | (uint8_t)(fb^0xFF);

      radio.stopListening();
      radio.setAddressWidth(2);
      radio.openReadingPipe(0, (uint64_t)pipe0);
      radio.openReadingPipe(1, (uint64_t)pipe1);
      radio.startListening();

      for (uint8_t ch = 2; ch <= 80; ch++) {
        radio.setChannel(ch);
        delayMicroseconds(200);
        if (radio.available()) {
          radio.read(buf, 32);
          addr_hits[fb]++;
          packets_seen++;
        }
        if ((ch & 0x0F) == 0) yield();
      }
    }

    scan_rounds++;

    if (scan_rounds % 3 == 0) {
      static char rpt[160];
      int rp = snprintf(rpt, sizeof(rpt), "SCAN#%lu top candidates: ", (unsigned long)scan_rounds);
      uint16_t tmp_hits[256];
      memcpy(tmp_hits, addr_hits, sizeof(addr_hits));
      for (int rep = 0; rep < 3; rep++) {
        uint16_t maxH = 0; int maxI = 0;
        for (int i = 0; i < 256; i++) if (tmp_hits[i] > maxH) { maxH=tmp_hits[i]; maxI=i; }
        if (maxH > 0 && rp < (int)sizeof(rpt) - 20) {
          rp += snprintf(rpt+rp, sizeof(rpt)-rp, "0x%02x(%d) ", maxI, maxH);
          tmp_hits[maxI] = 0;
        }
      }
      Serial.println(rpt);
      sendHTTP("SCAN", rpt);
    }

    // Sort a copy to find median — leave addr_hits intact for accumulation
    uint16_t tmp2[256];
    memcpy(tmp2, addr_hits, sizeof(addr_hits));
    for (int i = 0; i < 129; i++) {
      uint16_t minV = tmp2[i]; int minI = i;
      for (int j = i+1; j < 256; j++) if (tmp2[j] < minV) { minV=tmp2[j]; minI=j; }
      uint16_t t = tmp2[i]; tmp2[i] = tmp2[minI]; tmp2[minI] = t;
    }
    uint16_t median = tmp2[128];

    uint16_t bestHits = 0; int bestByte = -1;
    for (int i = 0; i < 256; i++) if (addr_hits[i] > bestHits) { bestHits=addr_hits[i]; bestByte=i; }

    if (scan_rounds >= 5 && bestByte >= 0 && bestHits >= median + 30) {
      static char msg[128];
      snprintf(msg, sizeof(msg),
        "PHASE1_DONE firstByte=0x%02x hits=%d vs median=%d — entering REFINE",
        bestByte, bestHits, median);
      Serial.printf(">>> %s\n", msg);
      sendHTTP("INFO", msg);

      // Enter Phase 1.5 — full-address refinement
      refine_fb           = (uint8_t)bestByte;
      refine_rounds       = 0;
      refine_ch           = 2;
      camp_count          = 0;
      num_full_cands      = 0;
      memset(full_cands, 0, sizeof(full_cands));
      addr_refining       = true;
      memset(addr_hits, 0, sizeof(addr_hits));
      scan_rounds         = 0;
    }
    return;
  }

  // ── Phase 2: target locked — capture packets, build log ──────
  for (uint8_t ch = 2; ch <= 80; ch++) {
    radio.setChannel(ch);
    delayMicroseconds(500);
    if (radio.available()) {
      radio.read(buf, 32);
      packets_seen++;
      // NOTE: do not touch target_channel here — Phase 1.5 locked it.
      rebuilt[0] = target_addr[0];
      memcpy(rebuilt + 1, buf, 31);
      if (!validateESBat(rebuilt, 32)) continue;  // real HID frames only

      if (log_len < (int)sizeof(log_buf) - 70) {
        log_len += snprintf(log_buf + log_len, sizeof(log_buf) - log_len,
                            "CH:%d ADDR:%02x:%02x:%02x:%02x:%02x PKT:",
                            ch, rebuilt[0], rebuilt[1], rebuilt[2],
                            rebuilt[3], rebuilt[4]);
        for (int i = 5; i < 16 && log_len < (int)sizeof(log_buf) - 4; i++)
          log_len += snprintf(log_buf + log_len, sizeof(log_buf) - log_len, "%02x ", rebuilt[i]);
        if (log_len < (int)sizeof(log_buf) - 2) log_buf[log_len++] = '\n';
      }
    }
    if ((ch & 0x0F) == 0) yield();
  }
}

// ================================================================
// MAIN LOOP
// ================================================================
void loop() {
  scanAllChannels();

  unsigned long now = millis();

  if (now - last_flush > 3000 && log_len > 0) {
    log_buf[log_len] = '\0';
    sendHTTP("SNIFF", log_buf);
    log_len = 0;
    last_flush = now;
  }

  // Dashboard marks us OFFLINE after 10s of silence. The address scan can
  // run 10-30s between other posts (REFINE dwells 120ms/channel), so send
  // a cheap keep-alive whenever nothing else has gone out recently.
  if (now - last_post_time > 2000) {
    sendHTTP("HB", ".");
  }
}
