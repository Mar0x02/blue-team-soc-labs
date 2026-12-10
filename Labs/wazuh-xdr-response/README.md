# Wazuh XDR Response — Vulnerability Detection + Malware Detection + Active Response

> 🟢 **STATUS: Fase 1 selesai & tervalidasi (2026-12-10).** Fase 2-3 nyusul.

## Tujuan

Simulasiin alur XDR Wazuh yang collaborative — bukan cuma deteksi, tapi nyambungin kenapa sebuah host rentan, apa yang mendarat di host itu, dan gimana sistem merespons otomatis tanpa analis mencet tombol manual. Tiga fitur Wazuh digabung jadi satu skenario:

1. **Vulnerability Detection** — flag paket vulnerable di Web-Server (Apache/PHP/MySQL stack DVWA yang emang sengaja outdated), jadi *konteks kenapa* box ini kebobolan di lab-lab sebelumnya (SQLi, Command Injection, File Upload).
2. **Malware Detection** — integrasi VirusTotal/YARA ke FIM yang udah jalan di Web-Server. Replay drop webshell `b374k` (hash udah dicatat di [`Labs/pyramid-of-pain/Hash/README.md`](../pyramid-of-pain/Hash/README.md)) dan liat Wazuh flag otomatis.
3. **Active Response** — begitu alert malware/webshell fire, trigger response otomatis (block IP attacker / quarantine file / kill proses) — nutup loop dari *detect* ke *contain*, gak berhenti di alert doang.

Target: **Web-Server (`10.10.10.10`)** — udah ada FIM `realtime` jalan dari lab File Upload, jadi pondasinya udah ada.

Alur dites **berurutan dalam 1 skenario** (bukan 3 fitur dites terpisah terus digabung belakangan) — biar writeup-nya nyambung sebagai satu cerita.

---

## Prerequisites

- Wazuh Manager (Dell) versi yang kepasang (cek `wazuh-control info` — isi versinya di sini pas mulai Fase 1).
- Wazuh Agent di Web-Server udah connect & FIM aktif (lihat [`Infrastructure/web-server-fim-setup.md`](../../Infrastructure/web-server-fim-setup.md)).
- Akun VirusTotal (API key, free tier cukup buat lab-scale) — buat Fase 2.
- Sample webshell `b374k` (`shell.php`) dari lab [File Upload](../web-server-attack/) — hash referensinya udah ada, file-nya di-replay drop ulang buat trigger live.

---

## Fase 1 — Vulnerability Detection

**Status: selesai & tervalidasi (2026-12-10).**

### Investigasi awal: "cuma 1 package kedetect"

Pas pertama kali dicek, Web-Server cuma nunjuk 1 package (`wazuh-agent` doang, 1 CVE Medium) di dashboard Vulnerability Detection — dibanding `ubuntu-victim` yang 1,992 packages. Sempet dicurigai pipeline gagal (restart `wazuh-agent`, restart `wazuh-manager`, hapus local database Syscollector) — semua gak ngubah apa-apa.

Ternyata ini **false alarm**: app **Vulnerability Detection** di Dashboard index pattern-nya cuma punya 2 opsi (`wazuh-alerts-*` / `wazuh-archives-*`), gak ada akses ke index raw inventory. Jadi tab "Inventory"/"Top 5 Packages" di app itu emang by design cuma nampilin package yang **match CVE** (jadi alert) — bukan daftar lengkap semua package yang ke-scan Syscollector.

Verifikasi lewat **Discover** (index pattern `wazuh-states-inventory-*`, filter `agent.name:"web-server"`) → **1,196 hits** (hardware + interfaces + networks + packages lengkap, termasuk `php-mbstring`, `python3-pexpect`, `manpages`, dll — cocok sama 867 package `dpkg -l`). Syscollector (`wodle name="syscollector"`, `scan_on_start: yes`, `interval: 1h`) dan Indexer Harvester-nya **sehat dari awal**; Web-Server emang genuinely cuma punya 1 CVE match, bukan pipeline gagal.

### Validasi deteksi real: downgrade `curl`

Biar yakin detection logic-nya beneran jalan (bukan cuma pipeline nyambung), sengaja downgrade `curl` ke versi pre-patch yang masih ke-retain di pocket rilis dasar Ubuntu (`apt-cache policy curl` nunjuk 2 versi: `8.18.0-1ubuntu2.8` ter-patch vs `8.18.0-1ubuntu2` versi awal rilis):

```
sudo apt-get install curl=8.18.0-1ubuntu2 libcurl4t64=8.18.0-1ubuntu2 --allow-downgrades
sudo apt-mark hold curl libcurl4t64
sudo systemctl restart wazuh-agent   # trigger Syscollector scan_on_start instan
```

Hasil: Vulnerability Detection **berhasil nangkep CVE baru** buat `curl`/`libcurl4t64` versi lama itu setelah Syscollector rescan — konfirmasi detection logic-nya beneran correlate versi package vs CVE database, bukan cuma nampilin cache lama. Total **61 hits** buat Web-Server: **18 Critical, 30 High, 13 Medium** — `libcurl4t64` 8.18.0-1ubuntu2 sendirian match **30 CVE berbeda** (CVE-2026-9547, -9545, -9080, -9079, -8927, -5545, -13608, -12064, -80229, -10536, -4873, -80230, -8926, -6429, dll), `curl` 30, sisanya `wazuh-agent` 1.

Catatan teknis: biar hits ini kebaca penuh, index pattern di app Vulnerability Detection perlu di-switch dari default `wazuh-alerts-*` ke **`wazuh-archives-*`** (archives nyimpen full event stream, bukan cuma yang lolos filter alert) — konsisten sama temuan sebelumnya soal app ini scope-nya terbatas ke index tertentu, bukan baca langsung dari `wazuh-states-inventory-*`.

Setelah itu `curl`/`libcurl4t64` di-upgrade balik ke versi patched (`8.18.0-1ubuntu2.8`, `apt-mark unhold` → `apt-get install --only-upgrade`), restart agent buat rescan — dashboard balik lagi ke baseline awal (**0 Critical, 0 High, 1 Medium**, cuma `wazuh-agent`). Round-trip ini nutup bukti kalau detection-nya **live & dinamis** (ngikutin state package terkini), bukan cache yang nyangkut.

Screenshot: [`asset/discover-states-inventory-1196-hits.png`](asset/discover-states-inventory-1196-hits.png) (Discover, 1,196 hits raw inventory), [`asset/vuln-detection-dashboard-curl-vulnerable.png`](asset/vuln-detection-dashboard-curl-vulnerable.png) (Dashboard, 18 Critical/30 High/13 Medium saat vulnerable), [`asset/vuln-detection-inventory-61-hits.png`](asset/vuln-detection-inventory-61-hits.png) (Inventory tab, 61 hits detail per-CVE), [`asset/vuln-detection-dashboard-baseline-after-patch.png`](asset/vuln-detection-dashboard-baseline-after-patch.png) (Dashboard setelah di-patch balik, kembali ke baseline 0/0/1).

### Insiden sampingan: LimaCharlie auto-kill proses instalasi

Downgrade `curl` motong kernel image update yang lagi pending (`linux-image-7.0.0-44-generic` + trigger `dracut`), dan proses `update-initramfs`-nya **berulang kali ke-SIGKILL (exit 137)** pas `dpkg --configure -a`. Dicurigai OOM dulu (RAM VM cuma 2.5GB) — tapi `dmesg`/`journalctl -k` kosong, gak ada entry OOM/kill sama sekali, `systemd-oomd` juga gak ada di sistem.

Biang keroknya: **`limacharlie.service` masih active & running** di Web-Server (sisa dari lab EDR LimaCharlie+Caldera sebelumnya). Konfirmasi awal: `sudo systemctl stop limacharlie` → retry `dpkg --configure -a` → langsung sukses tanpa kill.

**Root cause rule dikonfirmasi via reproduksi live** (trigger ulang `sudo update-initramfs -u -k all -v` sambil mantau tab Detections LimaCharlie): bukan 1 rule generik, tapi **4 D&R rule fire bersamaan** dalam hitungan detik, semua false positive dari perilaku normal `dracut` pas build initramfs:

1. **Chmod Targeting Sensitive Directories** (`sigma-lnx-proc_creation_lnx_chmod_targeting_sensitive_directories.yml`, severity medium) — dracut `chmod` ratusan file di staging dir-nya sendiri (`/var/tmp/dracut.XXXXXXX/initramfs/...`).
2. **FIM Detection Alert - modified /tmp** — dracut nulis banyak file ke `/var/tmp` (staging area yang wajar).
3. **Potential Suspicious Change To Sensitive/Critical Files** — dracut `sed`/modify config (`UseSimpledrm`, dll) buat di-embed ke initrd.
4. **CRITICAL: Credential File Access from Tmp-Spawned Process** (tag `credential_access_from_tmp`) — dracut nge-`grep` `/etc/passwd`/`/etc/group` (`grep -s ^systemd-net...`, `grep -s ^adm: /etc/...`) dari proses yang di-spawn dari `/var/tmp`, buat nyalin info user/group ke initrd. Perilaku ini legit, tapi polanya identik sama indikator malware yang nyoba curi credential dari proses staging di `/tmp`.

Rule #4 (severity **CRITICAL**) yang jadi pemicu auto-kill — dan ini **bukan community rule yang kebetulan nyenggol**, tapi custom rule buatan sendiri dari lab [EDR Detection & Response](../edr/limacharlie/Detection%26Response/) sebelumnya, yang emang didesain punya **response action beneran** (bukan cuma alert) buat auto-kill proses yang match pattern "credential access dari proses yang di-spawn dari `/tmp`" (skenario aslinya: attacker nyuri `/etc/shadow` dari proses staging di `/tmp`, lihat `nohup-kill` mechanism di lab itu).

Ini **genuine false positive**: `dracut` secara legit juga nge-`grep` `/etc/passwd`/`/etc/group` dari proses yang di-spawn dari `/var/tmp` (staging dir-nya) — bukan buat nyuri credential, tapi buat nyalin data user/group ke initrd. Rule-nya match **pola perilaku** (proses dari `/tmp` + akses file user/group), bukan intent, jadi dracut ikut kena meski aktivitasnya sah.

### Fix: exclusion rule buat dracut (diterapkan & tervalidasi)

Rule [`lnx-response-credential-access-from-tmp.yml`](../../Detection-Engineer/sigma-lima-charlie/lnx-response-credential-access-from-tmp.yml) (`Detection-Engineer/sigma-lima-charlie/`) ditambahin exclusion — skip kill kalau `PARENT/COMMAND_LINE` mengandung `/usr/bin/dracut` (sintaks final pake flag `not: true`, bukan wrapper `op: not` yang sempet salah ditulis):

```yaml
detect:
    event: NEW_PROCESS
    op: and
    rules:
        - op: or
          rules:
              - op: contains
                path: event/COMMAND_LINE
                value: /etc/shadow
              - op: contains
                path: event/COMMAND_LINE
                value: /etc/passwd
        - op: contains
          path: event/PARENT/COMMAND_LINE
          value: /usr/bin/dracut
          not: true
```

**Tervalidasi live**: reproduksi ulang `sudo update-initramfs -u -k all -v` setelah rule di-deploy ke LimaCharlie console → proses selesai bersih sampai akhir (`*** Moving image file ... done ***`), gak ada `Killed`, gak perlu stop sensor LimaCharlie lagi.

**Catatan penting — scope exclusion ini sempit by design.** Rule aslinya ternyata jauh lebih luas dari namanya (`credential-access-from-tmp`): logic-nya cuma cek `COMMAND_LINE` mengandung `/etc/shadow`/`/etc/passwd`, **tanpa pernah beneran ngecek asal proses dari `/tmp`** — jadi siapapun (termasuk admin yang ngetik manual) yang jalanin command nyebut `/etc/passwd` bakal ke-kill juga (kebukti: `cat /etc/passwd` langsung di SSH session bikin session itu sendiri ke-disconnect, karena response-nya kill `PARENT_PROCESS_ID`). Opsi nambahin gate "parent harus dari `/tmp`" **sengaja gak dipakai** — itu udah pernah dicoba & kebukti gak reliable di lab [EDR Detection & Response](../edr/limacharlie/Detection%26Response/) (proses yang di-exec lewat wrapper/coreutils multicall nunjukin path binary wrapper-nya, bukan target asli). Tuning lebih lanjut (misal exclude kalau parent command line persis `-bash`, buat ngelindungin shell interaktif admin) **di-defer ke sesi terpisah** — bukan scope lab ini.

Screenshot reproduksi live: [`asset/limacharlie-detections-dracut-chmod-flood.png`](asset/limacharlie-detections-dracut-chmod-flood.png) & [`asset/limacharlie-detections-dracut-chmod-flood-2.png`](asset/limacharlie-detections-dracut-chmod-flood-2.png) (flood detection sebelum fix, 2026-12-10 06:39 UTC).

## Fase 2 — Malware Detection

*(belum dimulai)*

Rencana: setup integrasi VirusTotal (atau YARA kalau VT API key jadi masalah) di `ossec.conf` Manager. Replay drop `shell.php` (`b374k`) ke `hackable/uploads/` lewat exploit File Upload yang sama kayak lab sebelumnya. Verifikasi FIM `syscheck` nangkep file baru, lanjut integrasi VT/YARA flag hash-nya sebagai malicious.

## Fase 3 — Active Response

*(belum dimulai)*

Rencana: konfigurasi `<active-response>` block di `ossec.conf`, trigger dari rule alert Fase 2 (malware detected / webshell FIM). Opsi response: `firewall-drop` (block IP attacker yang upload) atau script custom buat quarantine/delete file & kill proses terkait. Verifikasi response ke-trigger otomatis tanpa intervensi manual.

---

## Verifikasi

*(diisi di akhir — ringkasan apakah 3 fase ke-chain end-to-end: vuln context → malware flagged → auto-contained)*
