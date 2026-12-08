# Suricata — Inline IPS Mode & Ruleset NIDS/NIPS Lanjutan

## Tujuan

Upgrade Suricata di pfSense dari **IDS-only** (lihat [`pfsense-suricata-setup.md`](../pfsense-suricata-setup.md)) ke **Inline IPS Mode** — bikin rule dengan action `drop` beneran nyegat/discard paket, bukan cuma nge-alert — plus perluasan ruleset buat lab [NIDS/NIPS Suricata](../../Labs/nids-nips/README.md): deteksi port scanning (Nmap) dan web recon (Nikto/Gobuster/sqlmap) di atas ruleset web-attack yang udah ada, lengkap sama keputusan exposure NAT yang disengaja biar scan-nya punya visibility penuh. Lab resmi pindah dari fase **detection** ke fase **prevention** (roadmap belajar: detection → cleaning → prevention → SOAR).

---

## Prerequisites

- Suricata di pfSense sudah running di interface LAN1 (IDS mode) — lihat [`pfsense-suricata-setup.md`](../pfsense-suricata-setup.md)
- NIC interface LAN1 pake driver yang kompatibel netmap (`bnxt, cc, cxgbe, cxl, em, ena, ice, igb, igc, ix, ixgbe, ixl, lem, re, vmx, vtnet`) — lab ini pake driver `em` (`em1`)
- Sentinel WAF proxy live di depan DVWA — lihat [`waf/sentinel-waf/README.md`](../waf/sentinel-waf/README.md)

---

## Step-by-Step

### 1. Upgrade Legacy → Inline IPS Mode

Suricata di pfSense punya 2 mode blocking yang beda arsitektur:

- **Legacy Mode** — Suricata tetap passive/sniffing (PCAP engine, copy paket). Pas rule match, ada **"leakage"**: paket yang jadi pemicu match itu sendiri tetep lolos duluan, baru IP offender diblokir buat koneksi selanjutnya lewat pf table. Lebih ke auto-blocklist reaktif, bukan beneran nyegat payload-nya.
- **Inline Mode** — Suricata disisipin **langsung di jalur forwarding** (netmap), ngecek paket SEBELUM diterusin ke host network stack. Rule dengan action `DROP` bikin paketnya **didiscard langsung, zero leakage**.

**Dipilih Inline Mode**, bukan Legacy — biar dapet pelajaran IPS yang "lengkap" (termasuk risiko nyatanya: kalau rule salah/terlalu luas, yang kena bukan cuma missed detection, tapi traffic legit beneran ke-drop).

**Syarat wajib — disable hardware offloading:** Suricata eksplisit nolak jalan bener di Inline Mode kalau **Hardware Checksum Offloading**, **Hardware TCP Segmentation Offloading**, sama **Hardware Large Receive Offloading** masih aktif (bisa korup paket di netmap). Dicek & dibenerin di **System → Advanced → Networking** → centang ketiga opsi **"Disable hardware ... offload"** → **Save** → **reboot pfSense** (perubahan ini baru efektif setelah reboot/re-configure interface).

**Aktifkan Inline Mode di interface LAN1** — **Services → Suricata → Interfaces → LAN1 → LAN Settings**, scroll ke section **"Alert and Block Settings"**:

```
IPS Mode        : Inline Mode (dari default "Legacy Mode")
Netmap Threads  : auto (default — Suricata query jumlah netmap queue yang didukung NIC, di lab ini cuma 1 queue, jadi isi manual pun hasilnya sama)
```

Lanjut ke section **"Performance and Detection Engine Settings"**:

```
Run Mode : Workers (dari default "AutoFP" — direkomendasikan eksplisit di tooltip package buat performa Inline IPS)
```

**Save**, lalu restart Suricata di interface LAN1 (cek status jalan normal, gak crash loop — risiko utama kalau driver NIC gak kompatibel netmap, tapi `em` udah masuk daftar yang didukung).

![Konfigurasi final: IPS Mode Inline, Netmap Threads auto, Run Mode Workers](asset/pfsense-suricata-ips-inline-mode-config.png)

> `Block Offenders` dibiarin apa adanya (checked/unchecked gak masalah) — field ini & field terkait Legacy blocking (`Which IP to Block`, `Block On DROP Only`, `Kill States`) otomatis di-ignore selama `IPS Mode` di-set ke Inline, berdasarkan catatan di UI package-nya sendiri.

Inline Mode doang **belum bikin apa-apa ke-block** — rule yang aktif awalnya semua masih action `alert`. Supaya beneran prevention, custom rule di [`Detection-Engineer/suricata-trigger-rule/custom.rules`](../../Detection-Engineer/suricata-trigger-rule/custom.rules) perlu dikonversi selektif dari `alert` ke `drop` (gak borongan semua sekaligus — mulai dari yang paling spesifik/kecil risiko false-positive), baru di-replay attack yang sama buat verifikasi paketnya beneran gak nyampe ke target.

### 2. Exposure NAT 0-1023

Default NAT Port Forward di pfSense cuma scope port `80` (buat WAF/DVWA). Supaya rule scan-detection (`1000011`-`1000015`) punya visibility ke scan range penuh (misal `nmap -sS -p 0-1023`), diputuskan **buka NAT range luas** ke target NAT (`10.10.10.5`, WAF Sentinel — bukan `10.10.10.10` Web-Server langsung, karena NAT emang udah di-repoint ke WAF sejak lab Sentinel WAF live), bukan mindahin Suricata ke interface WAN atau ngandelin recon dari dalam LAN.

**Kenapa:** narasi lab sengaja "penuh celah" — exposure luas realistis kayak environment enterprise yang port-port rendahnya ketinggalan ter-restrict — terus Suricata (lewat rule + `rate_filter`) jadi **compensating control** yang kebukti nutup gap itu. Lebih menarik buat storytelling blue team dibanding infra yang rapi dari awal.

**Implementasi (Firewall → NAT → Port Forward, edit rule WAN existing):**
```
Dest. Ports : 1 - 1023   (bukan 0 — pfSense nolak port 0, invalid buat TCP/UDP)
NAT Ports   : 1 - 1023   (WAJIB angka start sama kayak Dest. Ports, biar 1:1 port mapping)
NAT IP      : 10.10.10.5
```

Kalau `NAT Ports` start-nya beda (misal kebawa default `80`), hasilnya jadi **offset mapping** (port masuk `1` → diterusin ke `:80`, port `2` → `:81`, dst) — bukan 1:1. Port masuk harus ketemu port keluar yang sama biar scan beneran kena rule yang presisi.

**Efek samping yang diterima sadar:** port lain yang punya service beneran di VM WAF (misal SSH `:22`, dipakai buat manajemen lewat WireGuard) ikut ke-expose ke Kali/external. Ini bagian dari filosofi exposure luas, bukan kebocoran gak disengaja — tapi disarankan exposure ini cuma aktif selama durasi testing (disable kalau lab lagi gak dipakai, berhubung nempel ke hotspot WiFi yang mungkin dipakai buat hal lain).

### 3. Ruleset Custom Lengkap

Isi lengkap + SID per rule ada di source-nya langsung: [`Detection-Engineer/suricata-trigger-rule/custom.rules`](../../Detection-Engineer/suricata-trigger-rule/custom.rules) — scan/recon (Nmap SYN/NULL/Xmas/ping sweep/NSE), web attack (command injection, XSS, SQLi), upload/webshell, outbound/C2, web recon (Nikto/Gobuster/sqlmap), dan known-good egress pass rule.

Egress `1000005` (outbound GET dari Web-Server) dibikin **drop langsung** (zero-trust default-deny), bukan alert-dulu-baru-drop — keputusan eksplisit user, override dari rekomendasi awal "observe-first". Konsekuensinya: tiap kebutuhan egress baru (misal `apt update`) wajib ditambah manual jadi `pass` rule, gak ada allowlist otomatis.

**Preview rule baru buat lab ini** (scan detection + web recon, `sid:1000011`-`1000015` & `1000101`-`1000104` — rule web attack lain udah ada duluan dari lab Command Injection):

```
alert tcp any any -> $HTTP_SERVERS any (msg:"SCAN Nmap SYN scan: banyak SYN dari satu sumber"; flags:S; classtype:attempted-recon; sid:1000011; rev:1;)
alert tcp any any -> $HTTP_SERVERS any (msg:"SCAN Nmap NULL scan: paket TCP tanpa flag"; flags:0; classtype:attempted-recon; sid:1000012; rev:1;)
alert tcp any any -> $HTTP_SERVERS any (msg:"SCAN Nmap Xmas scan: flag FIN+PSH+URG"; flags:FPU; classtype:attempted-recon; sid:1000013; rev:1;)
alert icmp any any -> $HTTP_SERVERS any (msg:"SCAN Nmap ping sweep: ICMP echo kosong ke banyak host"; itype:8; dsize:0; classtype:network-scan; sid:1000014; rev:1;)
alert http any any -> $HTTP_SERVERS any (msg:"SCAN Nmap NSE: user-agent Nmap scripting engine"; flow:established,to_server; http.user_agent; content:"Nmap Scripting Engine"; nocase; classtype:network-scan; sid:1000015; rev:1;)

drop http any any -> $HTTP_SERVERS any (msg:"WEB-RECON Nikto/SQLMap User-Agent"; flow:to_server,established; http.user_agent; content:"Nikto"; nocase; fast_pattern; sid:1000101; rev:2;)
alert http any any -> $HTTP_SERVERS any (msg:"WEB-RECON Possible scanner - high rate 404 response"; flow:to_client,established; http.stat_code; content:"404"; classtype:web-application-attack; sid:1000102; rev:1;)
alert http any any -> $HTTP_SERVERS any (msg:"WEB-RECON Header FingerPrint Strange"; flow:to_server,established; http.header; content:!"Accept:"; nocase; sid:1000103; rev:1;)
drop http any any -> $HTTP_SERVERS any (msg:"WEB-RECON SqlMap User-Agent"; flow:to_server,established; http.user_agent; content:"sqlmap"; nocase; fast_pattern; sid:1000104; rev:1;)
```

### 4. Apply ke pfSense & Gotcha Parsing

Dua jenis error ketemu pas apply `custom.rules` (log `Suricata-Main` abis rule reload):

1. **Rule ditulis multi-line tanpa backslash continuation** (`1000011`-`1000015`, `1000018`, `1000101`-`1000104`) — Suricata rule file gak terima rule kepecah ke banyak baris mentah; parser cuma baca baris pertama ("Signature missing sid"), lalu nabrak baris penutup `)` ("no rule options"). **Fix:** semua rule disatuin jadi 1 baris penuh (bisa juga pakai `\` di akhir tiap baris kalau mau tetep multi-line, tapi one-line lebih konsisten sama rule lain di file).
2. **`http_uri;`/`http_header;` (gaya modifier lama)** dipakai tanpa `content` keyword sebelumnya (`1000017` SQLi dan `1000103` header fingerprint) — gaya lama butuh `content` duluan baru modifier-nya nempel. **Fix:** ganti ke sticky buffer dot-notation (`http.uri;`, `http.header;`) yang bisa langsung disusul `pcre`/`content` tanpa butuh urutan itu.

### 5. `treshold.config` — Rate Limiting per Rule

Source-nya: [`Detection-Engineer/suricata-trigger-rule/treshold.config`](../../Detection-Engineer/suricata-trigger-rule/treshold.config).

```
rate_filter gen_id 1, sig_id 1000011, track by_src, count 15, seconds 5, new_action drop, timeout 300
rate_filter gen_id 1, sig_id 1000012, track by_src, count 1, seconds 60, new_action drop, timeout 600
rate_filter gen_id 1, sig_id 1000013, track by_src, count 1, seconds 60, new_action drop, timeout 120
rate_filter gen_id 1, sig_id 1000014, track by_src, count 10, seconds 10, new_action drop, timeout 120
rate_filter gen_id 1, sig_id 1000015, track by_src, count 1, seconds 60, new_action drop, timeout 120
rate_filter gen_id 1, sig_id 1000102, track by_src, count 20, seconds 5, new_action drop, timeout 300
rate_filter gen_id 1, sig_id 1000103, track by_src, count 5, seconds 5, new_action drop, timeout 300
```

Scope-nya **per-signature/per-paket match** (cuma paket yang match sig itu dari src itu yang di-drop, selama `timeout` detik), **bukan full IP-ban** — mekanisme full IP-ban ("Block Offenders"/Legacy Blocking) beda, dan otomatis di-ignore selama `IPS Mode` = Inline Mode (lihat Step 1 di atas).

Diterapkan ke pfSense **bukan** lewat tab Rules (itu buat `custom.rules`), tapi:

```
Services → Suricata → Suppress (tab global, list standalone — bukan nempel langsung ke interface)
  → + Add → kasih List Name → paste isi treshold.config → Save
Services → Suricata → Interfaces → LAN1 → Edit
  → pilih/assign Suppress List yang baru dibuat ke interface LAN1 → Save
```

---

## Verifikasi

✅ **Blocking CONFIRMED LIVE (2026-11-24).** Rule `sid:1000010` (duplikat `sid:1000003` dengan action `drop`) di-replay pakai payload command injection asli (`;id`) dari Kali ke `10.10.10.5` (WAF, bukan langsung ke DVWA `10.10.10.10` — lihat catatan topologi di bawah). Hasil:

- **Sisi client (Kali):** request browser timeout (`The connection has timed out`, `192.168.43.100/vulnerabilities/exec/#`) — paket beneran gak nyampe/gak dapet respons, bukan cuma delay.
- **Sisi Suricata (Alert Log):** dua rule sama-sama match paket yang sama di jam `22:05:24` — `sid:1000003` (`alert`, baris biasa) dan `sid:1000010` (`drop`, baris **highlighted merah + ikon block**). Sesuai priority aksi Suricata (`pass > drop > reject > alert`), `drop` menang dan paketnya didiscard — logging dua-duanya tetep jalan, cuma nasib paketnya yang ditentuin rule `drop`.

![Client Kali timeout saat request command injection dikirim](asset/pfsense-suricata-ips-inline-drop-client-timeout.png)
![Alert log: sid:1000003 (alert) vs sid:1000010 (drop, highlighted) match paket yang sama](asset/pfsense-suricata-ips-inline-drop-alert-log-confirmed.png)
![Custom Rules live: rule drop (sid:1000010) ditambah berdampingan sama rule alert asli](asset/pfsense-suricata-ips-inline-drop-custom-rules-live.png)

**Catatan topologi (penting):** target block ini `10.10.10.5` (WAF `sentinel-waf`, reverse proxy di depan DVWA — lihat [`waf/sentinel-waf/README.md`](../waf/sentinel-waf/README.md)), bukan `10.10.10.10` (DVWA langsung). Suricata Inline di LAN1 kebukti bisa lihat & drop traffic di KEDUA hop (Kali→WAF `192.168.43.193→10.10.10.5` dan juga WAF→DVWA `10.10.10.5→10.10.10.10` muncul di log terpisah) — jadi topologi WAF-di-depan-webapp TIDAK jadi blind spot buat Suricata, kontra dugaan awal soal lateral traffic antar host di subnet yang sama.

**Belum dirapihin (technical debt, dicatat apa adanya):** `custom.rules` sempet ada `sid:1000003` (`alert`) dan `sid:1000010` (`drop`) berdampingan (duplikat logic buat pembuktian cepat priority `drop` vs `alert`) — **sudah dikonsolidasi** di ruleset Step 3 di atas (`1000003` sekarang langsung `drop`, `1000010` dihapus). `sid:1000008` (reverse shell) masih `alert+threshold`, belum dikonversi ke `drop`.

✅ **Exposure NAT & ruleset (2026-12-07):**

| Cek | Ekspektasi | Hasil |
|---|---|---|
| NAT `1-1023` ke `10.10.10.5` — port 80 | Tetep reachable (jalur normal attack) | ✅ Response `302` redirect ke `login.php` (DVWA via WAF) |
| NAT `1-1023` ke `10.10.10.5` — port lain (misal 22) | Diterusin pfSense (bukan di-block di WAN) | ✅ Terbuka — SSH VM WAF ikut ke-expose (efek samping exposure luas yang disadari) |
| `custom.rules` parse clean di Suricata | `0 rules failed` | ✅ `9484 rules successfully loaded, 0 rules failed` (2x reload berturut-turut) |
| `treshold.config` (rate_filter) ke-load | `threshold-config: Threshold config parsed: N rule(s) found`, N > 0 | ✅ `Threshold config parsed: 7 rule(s) found` — semua 7 `rate_filter` kebaca |
