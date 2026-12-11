# Wazuh XDR Response — Vulnerability Detection + Malware Detection + Active Response

> 🟢 **STATUS: Fase 1, 2 & 3 selesai & tervalidasi end-to-end (2026-12-11).**

## Tujuan

Simulasiin alur XDR Wazuh yang collaborative — bukan cuma deteksi, tapi nyambungin kenapa sebuah host rentan, apa yang mendarat di host itu, dan gimana sistem merespons otomatis tanpa analis mencet tombol manual. Tiga fitur Wazuh digabung jadi satu skenario:

1. **Vulnerability Detection** — flag paket vulnerable di Web-Server (Apache/PHP/MySQL stack DVWA yang emang sengaja outdated), jadi *konteks kenapa* box ini kebobolan di lab-lab sebelumnya (SQLi, Command Injection, File Upload).
2. **Malware Detection** — integrasi **YARA** (custom rule sendiri, bukan VirusTotal — keputusan belajar bikin signature sendiri) ke FIM yang udah jalan di Web-Server. Replay drop webshell `b374k` (hash udah dicatat di [`Labs/pyramid-of-pain/Hash/README.md`](../pyramid-of-pain/Hash/README.md)) dan liat Wazuh flag otomatis.
3. **Active Response** — begitu FIM detect file baru masuk direktori upload, trigger scan YARA otomatis (real-time, bukan manual), dan alert hasilnya diteruskan ke Jira/Discord lewat pipeline `n8n` yang udah ada. Containment beneran (block IP / quarantine file / kill proses) jadi scope Fase 3.

Target: **Web-Server (`10.10.10.10`)** — udah ada FIM `realtime` jalan dari lab File Upload, jadi pondasinya udah ada.

Alur dites **berurutan dalam 1 skenario** (bukan 3 fitur dites terpisah terus digabung belakangan) — biar writeup-nya nyambung sebagai satu cerita.

---

## Prerequisites

- Wazuh Manager (Dell) versi yang kepasang (cek `wazuh-control info` — isi versinya di sini pas mulai Fase 1).
- Wazuh Agent di Web-Server udah connect & FIM aktif (lihat [`Infrastructure/web-server-fim-setup.md`](../../Infrastructure/web-server-fim-setup.md)).
- Binary `yara` ke-install di Web-Server (`sudo apt-get install -y yara`, versi `4.5.5-1` dari repo `universe`).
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

## Fase 2 — Malware Detection (YARA + Active Response)

**Status: selesai & tervalidasi end-to-end (2026-12-10).**

### Desain

```
File baru di-upload ke hackable/uploads/ (webshell b374k)
  → FIM syscheck detect "file added" (rule native 554)
  → custom rule scoping ke path upload (100711, level 7)
  → Active Response trigger (bind ke rules_id 100711, location local)
  → script yara-scan.py jalan di Web-Server, scan file pake rule custom
  → match → ditulis ke /var/log/yara-scan.log
  → localfile baru di ossec.conf Agent → decoder+rule custom (100712, level 12)
  → alert "malicious file detected"
  → Integrator custom-n8n forward (level ≥ 7, threshold yang udah ada dari Fase 1 setup)
  → n8n: branch baru skip AI+RAG Triage (YARA match udah deterministik, gak butuh AI nebak konteks) → langsung Discord
```

### Custom YARA rule — [`Detection-Engineer/yara/webshell-b374k.yar`](../../Detection-Engineer/yara/webshell-b374k.yar)

```yara
rule Webshell_b374k
{
    meta:
        description = "Deteksi webshell PHP b374k (varian 3.2.3)"
        reference = "https://github.com/b374k/b374k"
        hash_md5 = "a2115033fc5612bc9a7a3e63ecdd1465"

    strings:
        $banner = "b374k shell"
        $easter_egg = "Jayalah Indonesiaku"
        $repo = "github.com/b374k/b374k"
        $title_var = "$GLOBALS['title'] = \"b374k\""

    condition:
        2 of them
}
```

Signature diambil dari string banner asli di source `shell.php` (bukan generik), termasuk easter egg unik `"Jayalah Indonesiaku"` yang nyaris mustahil muncul di kode lain. `hash_md5` sengaja cuma ditaro di `meta:` (dokumentasi/provenance), **bukan** dipake sebagai kondisi match (`hash.md5(...)` di `condition:`) — konsisten sama prinsip Pyramid of Pain: hash gampang berubah total cuma dari 1 byte diubah, signature berbasis content/string jauh lebih tahan banting ke modifikasi kecil. `condition: 2 of them` (bukan `all` atau `1`) — toleran kalau 1 string diubah/dihapus, tapi tetep butuh korelasi 2 indikator biar presisi.

**Tervalidasi manual** sebelum di-wire ke Active Response: match ke sample resmi (`hackable/uploads/shell.php`, hash `a2115033...`) dan ke variant lain (`Shell.php`, beda hash tapi masih family `b374k`), **gak match** ke file benign (`index.php` DVWA) maupun webshell lain yang beda family (`shell.php` di webroot, ternyata bukan `b374k`).

### Active Response wiring

- **Rule scoping FIM** (`Detection-Engineer/wazuh/rule/yara-rules.xml`, `100711`, `if_sid 554`, `field name="file"` contains `hackable/uploads`) — biar AR cuma trigger buat file yang masuk direktori upload, bukan di mana pun FIM mantau.
- **Script Active Response** — [`Detection-Engineer/wazuh/active-response/yara-scan.py`](../../Detection-Engineer/wazuh/active-response/yara-scan.py), dipasang di `/var/ossec/active-response/bin/` Web-Server. Baca alert JSON dari stdin, ambil `syscheck.path`, `subprocess.run(["/usr/bin/yara", ...])` (list args, bukan `shell=True` — gak kena command injection walau nama file attacker-controlled), kalau match tulis 1 baris ke `/var/log/yara-scan.log` (nama file di-strip newline dulu, cegah log injection).
- **Decoder + rule hasil scan** (`yara-scan` decoder di `sentinel-waf-decoder.xml`, rule `100712` level 12) — parse baris log, raise alert baru.
- **Config Manager** (`ossec.conf` Dell): `<command><name>yara-scan</name><executable>yara-scan.py</executable></command>` + `<active-response><rules_id>100711</rules_id><location>local</location></active-response>`.
- **Config Agent** (`ossec.conf` Web-Server): `<localfile>` baru buat `/var/log/yara-scan.log`.

### Debugging: Active Response "ke-dispatch tapi gak pernah jalan"

Setup awal sempet 2x ketinggalan deploy (rule/decoder & config AR cuma masuk ke file repo, lupa di-copy ke live config Manager) — abis itu dibenerin, rule `100711` ke-konfirmasi fire tiap kali file baru masuk upload folder. Tapi Active Response-nya sendiri gak pernah keliatan jalan (log `/var/ossec/logs/active-responses.log` & `/var/log/yara-scan.log` tetep kosong), padahal konfigurasi di kedua sisi (Manager+Agent) udah bener.

Nyalain debug logging (`analysisd.debug=2`, `execd.debug=2`, `remoted.debug=2` di `local_internal_options.conf`) ngebuktiin Manager **beneran ngirim** command ke Agent (`ar-forward.c: Active response sent: #!-execd {...}` — JSON ini sekalian konfirmasi struktur field asli `parameters.alert.syscheck.path` yang dipake script). Sempet curiga ke koneksi Agent↔Manager yang flapping tiap ~5 menit (`Lost connection with manager` berulang) sebagai penyebab delay — tapi pola sebenernya beda: command-nya **ke-terima tapi nyangkut selamanya**, baru keproses kalau service di-restart.

**Root cause dikonfirmasi langsung** — `ps aux` nangkep proses `yara-scan.py` yang masih hidup menit-menitan setelah trigger (state `Ss`, sleeping). Cek `/proc/<pid>/fd/0` → `pipe:[...]` (stdin nyambung ke pipe), `/proc/<pid>/wchan` → `anon_pipe_read`. Artinya script **ngeblok di `json.load(sys.stdin)`**, yang nunggu EOF (pipe bener-bener ketutup) sebelum selesai baca — tapi `wazuh-execd` nulis JSON-nya ke pipe **tanpa pernah nutup ujung tulisnya**. Restart service (`execd` mati) maksa pipe ketutup paksa, baru script yang udah nyangkut itu kebuka blokirnya dan sempet nyelesein kerjaannya pas proses lagi di-terminate — itu kenapa keliatan "akhirnya jalan tapi telat/pas direstart doang".

**Fix**: ganti `json.load(sys.stdin)` jadi baca satu baris doang (`sys.stdin.readline()` → `json.loads(line)`) — berhenti begitu ketemu newline, gak perlu nunggu EOF. Setelah fix, Active Response jalan instan (`< 1 detik` dari file drop sampai `yara-scan.log` ke-tulis), gak ada proses nyangkut lagi (`ps aux` bersih).

### Integrasi n8n — skip AI Triage buat alert YARA

Alert YARA (`rule.id 100712`, level 12, deterministik — udah pasti tau itu apa, gak butuh AI nebak konteks) di-route lewat branch baru di n8n: node IF (`Logic Yara or Not`, `rule.id == 100712`) abis `Logic Enrichment Summary`, branch TRUE langsung ke node HTTP Request POST ke Discord webhook (skip `AI + RAG Triage` dan skip Jira ticketing — keputusan: cukup notifikasi Discord buat alert jenis ini). Branch FALSE (alert lain) tetep lewat flow AI+RAG Triage yang lama, gak keganggu.

**Gotcha field path**: field file path di payload webhook n8n ternyata `{{$json.data.file}}`, **bukan** `{{$json.syscheck.path}}` seperti struktur JSON di pesan internal Active Response (Manager→Agent) — dua struktur ini beda walau sama-sama asal dari alert yang sama. Dikonfirmasi langsung dari isi node Webhook n8n, bukan tebakan.

**Tervalidasi live**: drop file baru → Discord dapet notifikasi lengkap (`Summary`, `Description`, `File`, `Host`, `Rule ID`, `Timestamp` — semua field keisi, gak ada yang kosong) dalam hitungan detik, konsisten di beberapa kali percobaan ulang.

Screenshot: [`asset/n8n-execution-malware-branch-success.png`](asset/n8n-execution-malware-branch-success.png) (eksekusi n8n sukses, branch YARA ter-highlight), [`asset/discord-malware-notification-final-complete.png`](asset/discord-malware-notification-final-complete.png) (notifikasi Discord final, field lengkap).

## Fase 3 — Containment (File Quarantine)

**Status: selesai & tervalidasi end-to-end (2026-12-11).**

### Desain: scope dipersempit ke file quarantine

Taxonomy containment umum dibahas dulu (metode tergantung jenis ancaman): file berbahaya → quarantine/delete, outbound C2 → block IP, exfiltration → block IP/DNS sinkhole, proses jahat masih jalan → kill process. **Keputusan: Fase 3 cuma scope ke file quarantine** (move file ke direktori terisolasi + `chmod 000`, bukan delete langsung — biar evidence masih ada buat forensik).

Alasan nyempitin scope: webshell PHP `b374k` dieksekusi on-demand per HTTP request lewat worker Apache/PHP-FPM yang ephemeral — gak ada proses persisten yang perlu di-kill. Skenario ini juga gak punya komponen network C2/exfiltration. Nambahin block IP/DNS sinkhole/kill process di sini bakal over-engineering, gak relevan sama skenario nyata lab ini.

### Implementasi

Extend script Active Response yang sama dari Fase 2 ([`yara-scan.py`](../../Detection-Engineer/wazuh/active-response/yara-scan.py)) — begitu YARA match, sebelum ditulis ke log:

```python
QUARANTINE_DIR = "/var/ossec/quarantine"
...
os.makedirs(QUARANTINE_DIR, mode=0o700, exist_ok=True)
quarantine_name = timestamp.replace(":", "") + "_" + os.path.basename(file_path)
quarantine_path = os.path.join(QUARANTINE_DIR, quarantine_name)
shutil.move(file_path, quarantine_path)
os.chmod(quarantine_path, 0o000)
```

Nama file di quarantine di-prefix timestamp UTC (cegah collision kalau ada 2 webshell beda match dengan nama file sama). `chmod 000` ngunci total akses — gak ada yang bisa baca/tulis/eksekusi file itu lagi, termasuk owner aslinya (cuma `root` yang bisa tembus lewat `sudo`). Baris log ditambah field `quarantined=<path>`, jadi notifikasi Discord (pipeline n8n Fase 2 yang sama, gak ada perubahan) otomatis ikut bawa path quarantine-nya di `Description` (raw log di-forward apa adanya).

### Tervalidasi live

Upload webshell baru (`shell-v1.php`) ke `hackable/uploads/` → dalam hitungan detik:

- File **ilang** dari `hackable/uploads/` (ke-`move`, bukan copy).
- Muncul di `/var/ossec/quarantine/2026-12-11T032528Z_shell-v1.php`, permission `----------` (chmod 000 confirmed, bahkan owner aslinya `anang` gak bisa baca tanpa `sudo`).
- `/var/log/yara-scan.log` baris terakhir: `yara_match rule=Webshell_b374k file=/var/www/html/hackable/uploads/shell-v1.php quarantined=/var/ossec/quarantine/2026-12-11T032528Z_shell-v1.php`.
- Notifikasi Discord otomatis bawa field `quarantined=...` itu di `Description`, tanpa perubahan apapun di sisi n8n/webhook.

Screenshot: [`asset/discord-quarantine-notification.png`](asset/discord-quarantine-notification.png) (notifikasi Discord dengan field `quarantined`), [`asset/quarantine-dir-chmod000-confirmed.png`](asset/quarantine-dir-chmod000-confirmed.png) (`ls -la` quarantine dir, permission `----------`), [`asset/yara-scan-log-quarantined-field.png`](asset/yara-scan-log-quarantined-field.png) (`tail` log, field `quarantined` terisi).

---

## Verifikasi

Full chain ke-3 fase **tervalidasi end-to-end**: Vulnerability Detection kasih konteks kenapa Web-Server rentan (CVE di `curl`/`libcurl4t64`, confirmed live lewat downgrade+round-trip) → Malware Detection nangkep webshell `b374k` yang masuk lewat upload (custom YARA rule, FIM → Active Response → alert `100712`) → Containment otomatis ngunci file-nya (quarantine + `chmod 000`) tanpa intervensi manual analis, notifikasi lengkap sampai ke Discord di setiap fase. Satu-satunya bug besar yang ketemu sepanjang lab ini (`json.load(sys.stdin)` ngeblok nunggu EOF yang gak pernah dikirim `wazuh-execd`) udah di-fix di Fase 2 dan gak muncul lagi di Fase 3.
