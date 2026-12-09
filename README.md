# 🛡️ Blue Team SOC Labs

Selamat datang di **Blue Team SOC Labs**! 🚀

Repo ini adalah dokumentasi, *blueprint*, dan *knowledge base* dari home lab khusus **Blue Team (Detection & Response)** yang aku bangun. Fokus utama dari lab ini bukan cuma buat nge-hack, tapi lebih ke **gimana cara nge-detect, nge-analisis, dan nge-response** terhadap sistem yang udah ter-kompromi.

Lab ini dirancang untuk mensimulasikan lingkungan enterprise nyata, lengkap dengan SIEM, Firewall, Active Directory, dan integrasi AI untuk membantu analisis alert.

---

## 🖥️ Hardware & Device Architecture

Lab ini dijalankan menggunakan 3 device utama dengan pembagian tugas yang spesifik:

### 1. PC Utama (The VM Host)
*   **Spesifikasi:** AMD Ryzen 7 5700G | RAM 32 GB | SSD 512 GB | PSU Helio M1
*   **Peran:** Bertindak sebagai *hypervisor* (menggunakan VirtualBox/VMware/Proxmox) untuk menjalankan seluruh infrastruktur virtual (VM) dari lab ini.

### 2. Laptop Windows (Dell)
*   **Peran:** Dedicated **SIEM Server**.
*   **Fungsi:** Menjalankan **Wazuh Manager** (dan dashboard Wazuh/Kibana). Device ini akan menerima, memproses, dan memvisualisasikan seluruh log dan alert dari VM-VM yang ada di PC Utama.

### 3. Laptop Mac (M1)
*   **Peran:** **AI & Automation Brain**.
*   **Fungsi:** Menjalankan **Ollama** dan pipeline **RAG (Retrieval-Augmented Generation)**. Device ini akan menerima alert dari SIEM (Wazuh) dan menggunakan AI untuk melakukan triage otomatis, merangkum insiden, atau memberikan rekomendasi respons dalam bahasa manusia.

---

## 🌐 Virtual Infrastructure (The Lab Network)

Infrastruktur virtual di bawah ini adalah **baseline (standar)** yang berjalan di PC Utama. 

> **Catatan:** VM-VM ini bisa saja berubah, ditambah, atau dikurangi tergantung pada skenario lab spesifik yang sedang dijalankan. Setiap perubahan atau spesifikasi khusus untuk skenario tertentu akan didokumentasikan di dalam folder `labs/`.

| VM Name | OS / Role | Deskripsi & Fungsi |
| :--- | :--- | :--- |
| **pfSense** | pfSense / Firewall | Bertindak sebagai *Gateway*, *Router*, dan *Firewall* untuk memisahkan zona jaringan LAN1 (Server) dan LAN2 (Host). |
| **Ubuntu Server** | Ubuntu Server + DVWA | Target server. Di-install **DVWA** (Damn Vulnerable Web App) untuk simulasi kerentanan web. IP: `10.10.10.10` |
| **Windows Server** | Windows Server (AD DC) | Bertindak sebagai **Domain Controller** (Active Directory). Mengelola user, group policy, dan autentikasi terpusat. IP: `10.10.10.20` |
| **Windows 7** | Windows 7 | *Victim Workstation*. Target utama simulasi phishing, ransomware, dan lateral movement. IP: `10.10.20.10` |
| **Windows XP** | Windows XP | *Victim Workstation* legacy. Simulasi endpoint lama tanpa patch. IP: `10.10.20.20` |
| **Ubuntu Host** | Ubuntu Desktop | *Victim Workstation* Linux. Simulasi serangan di lingkungan Linux. IP: `10.10.20.30` |
| **Kali Linux** | Kali Linux (External Attacker) | Mesin penyerang. Posisi **di luar firewall** (hotspot `192.168.43.x`) — mensimulasikan external attacker yang menyerang via internet/WAN pfSense. |

---

## 🧠 Lab Philosophy & Rules

1.  **Detection First:** Kita tidak cuma fokus pada "gimana cara nge-exploit", tapi "gimana cara SIEM nge-detect exploit tersebut" dan "gimana cara AI nge-rangkum alert-nya".
2.  **External Attacker Simulation:** Kali Linux diposisikan di luar firewall (hotspot) sebagai external attacker — menyerang via WAN pfSense untuk mensimulasikan serangan dari internet. Ini memaksa traffic melewati pfSense sehingga bisa dilog dan dideteksi.
3.  **Dynamic Environments:** Daftar VM di atas adalah *base environment*. Jika ada lab yang butuh VM tambahan (misal: database server, mail server), detailnya akan ditulis di `Labs/[nama-lab]/README.md`.
4.  **AI-Assisted SOC:** Memanfaatkan Mac M1 untuk mengubah log mentah yang membingungkan menjadi insight yang bisa dibaca oleh analis L1.

---

## ✅ Status Progress

### AI & SIEM Core (M1 + Dell)

| Komponen | Status | Keterangan |
| :--- | :---: | :--- |
| Dell — Ubuntu Server + Wazuh All-in-One | ✅ Done | Manager + Indexer + Dashboard running |
| M1 — Ollama + model stack | ✅ Done | `llama3.2:1b`, `3b`, `qwen2.5:4b`, `nomic-embed-text` ter-pull |
| M1 — RAG pipeline (ingest scripts) | ✅ Done | 5 script ingest: Sigma, YARA, MITRE, CVE, THM |
| M1 — ChromaDB vector database | ✅ Done | Data Sigma + YARA + MITRE + CVE 2022–2026 ter-ingest |

![Wazuh Dashboard](./Infrastructure/asset/wazuh-dashboard.png)

### Infrastructure — VM & Network (PC)

PC udah datang dan seluruh VM infrastructure di baseline table (bagian [Virtual Infrastructure](#-virtual-infrastructure-the-lab-network) di atas) **sudah dibangun dan running**: pfSense (firewall + segmentasi LAN1/LAN2), Web-Server + DVWA, WIN AD (Domain Controller), Windows 7, Windows XP, Ubuntu Host, dan Kali Linux sebagai external attacker di hotspot. Detail step-by-step tiap komponen ada di `Infrastructure/*.md`.

### Wazuh Agent — Semua Endpoint Ter-monitor

Seluruh 5 endpoint victim (Ubuntu Host, Win7, WinXP, WIN AD, Web-Server) sudah punya Wazuh Agent terpasang dan ter-enroll ke Manager (Dell).

![Wazuh Agents](./Infrastructure/asset/wazuh-agent.png)

### Lab Attack Simulation

| Lab | Status | Temuan Utama |
| :--- | :---: | :--- |
| [**SQL Injection**](./Labs/web-server-attack/sql-injection/README.md) | ✅ Done | Default ruleset (`31106`) gak detect fase recon (`'`, `ORDER BY`); severity gak proporsional antara recon vs data exfiltration; custom Wazuh rule lagi dibangun bertahap |
| [**SQLi → `INTO OUTFILE` Webshell Attempt**](./Labs/web-server-attack/sqli-into-outfile-webshell/README.md) | ✅ Done | Eskalasi SQLi ke RCE lewat `INTO OUTFILE` **gagal** — privilege `FILE` gak nempel ke akun `dvwa`@`localhost` (grant di-scope ke `dvwa.*`, bukan global). Defense-in-depth gak sengaja: SQLi tetep berhasil (baca data), tapi privilege scoping database ngebatesin blast radius sampe gak bisa tulis file. Tetep ke-detect (`31106`, level 6) walau exploit-nya gagal |
| [**Command Injection**](./Labs/web-server-attack/command-injection/README.md) | ✅ Done | Command tereksekusi penuh (RCE, sampai arbitrary file write) + **reverse shell** (LOLBin: `sh`+`nc`+`mkfifo`); request **POST** gak ninggalin jejak payload di `access.log`, dan proses/koneksi reverse shell gak ke-detect sama sekali walau keliatan di `htop` — blind spot total, jadi basis penambahan **NIDS + auditd**. **Remediasi confirmed**: replay skenario yang sama sekarang ke-detect via auditd (rule `100300`) + Suricata custom rule (`100400`/SID `1000003`) |
| [**File Inclusion (LFI)**](./Labs/web-server-attack/file-inclusion/README.md) | ✅ Done | Path traversal ke `/etc/passwd` berhasil & ke-detect (`31106`); log poisoning gagal (`Permission denied`, tapi tetap ke-log); RCE akhirnya tercapai lewat kombinasi LFI + Command Injection (webshell). RFI di-skip (`allow_url_include` off default). **Generalisasi rule Command Injection**: auditd (`100300`) confirmed generalisasi (deteksi di layer proses OS), Suricata (`1000003`) **tidak** generalisasi (scope-nya spesifik POST body, LFI lewat GET gak match — butuh rule tambahan) |
| **XSS** ([Reflected](./Labs/web-server-attack/xss/reflected/README.md) → [Stored](./Labs/web-server-attack/xss/stored/README.md) → [DOM](./Labs/web-server-attack/xss/dom/README.md)) | ✅ Done | Reflected: rule `31105`/`31106` ke-detect langsung. Stored: blind spot **replay** ketemu (server gak pernah tau ada payload aktif pas visitor lain buka halaman) — ditutup pake **CSP Report-Only** (browser ngirim violation report independen dari request awal). DOM: fragment (`#...`) gak otomatis exploitable, cuma jalan lewat kombinasi reload+query string, dan request ke server tetap 100% bersih. **Gap detection engineering**: rule CSP `100404` awalnya asumsi "`script-src-elem` = selalu high-confidence", ternyata false positive 100% di modul yang punya inline `<script>` legit sendiri — di-tuning jadi kombinasi blocklist (`100407`) + allowlist (`100408`) |
| [**JavaScript Attacks**](./Labs/web-server-attack/javascript-attacks/README.md) | ✅ Done | Client-side trust bypass (`md5(rot13(phrase))`) confirmed — token dihitung ulang di Python tanpa buka browser sama sekali, server tetap nerima. Deteksi behavioral (`User-Agent`/`Referer`, bukan payload) confirmed jalan 3 tier (`100501`-`100503`). **Blind spot gak terduga**: decoder bawaan Wazuh gak nyimpen `Referer`/`User-Agent` (butuh sibling decoder tambahan) dan rule custom gak bisa menang ngelawan rule bawaan (`31108`) kalau didesain independen (butuh numpang `if_sid`) — insight: nulis rule yang "benar secara logika" gak cukup tanpa ngerti mesin resolusi SIEM-nya sendiri |
| [**File Upload**](./Labs/web-server-attack/file-upload/README.md) | ✅ Done | Webshell **b374k** berhasil diupload (bypass hidden field `MAX_FILE_SIZE` via `curl`) dan RCE penuh via UI terminal-nya. **FIM/syscheck** (layer baru, filesystem) confirmed jadi sinyal independen (`554`, "File added") terlepas dari isi request maupun proses; **auditd** (`100300`) confirmed generalisasi penuh ke vektor baru; **Suricata** confirmed kosong total (command dieksekusi dari dalam shell, gak lewat request HTTP baru). `access.log` sempet gagal divalidasi pas Wazuh Manager down, tapi retest berhasil: anomali `User-Agent`/`Referer` di request upload (rapuh, gampang di-spoof) dan anomali method+path (`POST` ke direktori upload, lebih robust) sama-sama confirmed jadi sinyal tambahan |
| [**Post-Compromise Activity (Full Attack Chain)**](./Labs/web-server-attack/full-attack-chain/README.md) | ✅ Done | Lanjutan dari **File Upload** (webshell udah ada). Fokus bukan privesc penuh, tapi ngumpulin artefak post-compromise (command execution, C2, enumerasi sistem, credential access, akses database) buat evaluasi coverage deteksi & noise alert lintas data source (Wazuh, auditd, access log, dll) |

Klik nama lab di kolom pertama buat baca writeup lengkapnya (payload, step-by-step, GIF evidence).

> **Kesimpulan akhir kedua lab:** SQLi ngajarin *"data-nya ada tapi rule-nya kurang"* (perlu custom rule), Command Injection ngajarin *"data-nya emang gak pernah ada"* (perlu data source baru — NIDS buat network, auditd buat process execution/LOLBin). Detail perbandingan + verifikasi remediasi lengkap ada di [`Labs/web-server-attack/command-injection/README.md`](./Labs/web-server-attack/command-injection/README.md#kesimpulan-akhir--sql-injection-vs-command-injection).

---

### Windows Endpoint Attack Simulation — Win7 (Sysmon)

Kill-chain MITRE ATT&CK end-to-end di **Win7 victim** (`10.10.20.10`, LAN2), masing-masing tahap lanjutan dari tahap sebelumnya, pake **Sysmon** (+ FIM, Suricata) sebagai data source utama (bukan DVWA/web lagi).

| Tahap (MITRE ATT&CK) | Status | Temuan Utama |
| :--- | :---: | :--- |
| [**Initial Access** — Phishing via Malicious LNK (T1566.001 + T1204.002)](<./Labs/os-client/Win-7/Initial Access/Phishing via Malicious LNK (T1566.001 + T1204.002)/README.md>) | ✅ Done | File `.lnk` nyamar jadi PDF, command tersembunyi di field `Arguments`. FIM (`554`) + Sysmon (`100601`/`100602`) confirmed nangkep delivery sampai download payload |
| [**Execution** — PowerShell Download Cradle (T1059.001)](<./Labs/os-client/Win-7/Execution/Command and Scripting Interpreter (T1059.001 - PowerShell)/README.md>) | ✅ Done | Encoded command `Net.WebClient.DownloadString` dari Kali sebagai staging/C2 tiruan — custom rule Sysmon confirmed, termasuk varian bypass flag singkatan (`-enc`/`-nop`) |
| [**Persistence** — Scheduled Task (T1053.005)](<./Labs/os-client/Win-7/Persistence/Scheduled Task (T1053.005)/README.md>) | ✅ Done | PowerShell dipasang jadi scheduled task auto-run tiap logon; rule korelasi confirmed fire live, termasuk deteksi eksekusi payload task-nya sendiri |
| [**Discovery** — System and Account Discovery (T1082 + T1087)](<./Labs/os-client/Win-7/Discovery/System and Account Discovery (T1082 + T1087)/README.md>) | ✅ Done | Enumerasi host/OS/user/privilege; rule frequency-burst confirmed fire live |
| [**Command and Control** — Meterpreter Payload Execution & C2 Callback (T1071 + T1095)](<./Labs/os-client/Win-7/Command and Control/Meterpreter Payload Execution & C2 Callback (T1071 + T1095)/README.md>) | ✅ Done | Lanjutan langsung dari gap di lab Initial Access (2 stage terakhir tadinya lolos Wazuh) — payload `update.exe` (msfvenom) dieksekusi, sesi meterpreter konek balik ke Kali, dideteksi bertingkat (`1000011`-`1000015` Suricata + fix `1000015` revisi) |

---

### WAF — Perbandingan 4 Varian

Lab serangan web (SQLi/XSS/Command Injection) yang sama, diuji ke **4 WAF berbeda** buat bandingin arsitektur deteksi/blocking & integrasi ke Wazuh.

| WAF | Status | Temuan Utama |
| :--- | :---: | :--- |
| [**ModSecurity (Build from Scratch)**](./Labs/waf/modsecurity-scratch/README.md) | ✅ Live | Deteksi end-to-end tervalidasi — serangan diblok (403) dan muncul jadi alert Wazuh (`100702`-`100704`, MITRE T1190) |
| [**ModSecurity + OWASP CRS**](./Labs/waf/modsecurity-crs/README.md) | ✅ Live | 3 skenario (CmdI/SQLi/XSS) diblok CRS 4.30.0 PL1. **Gap tag ditemukan:** command injection cuma nyangkut rule generik karena tag CRS (`attack-rce`) beda dari yang diasumsikan rule Wazuh |
| [**SafeLine (Semantic Engine)**](./Labs/waf/safeline/README.md) | ✅ Live | Block terbukti jalan (SQLi/XSS/CmdI + Rate Limiting + Allow&Deny). Gap: command injection `\| id` lolos. Rate Limiting & Allow/Deny action **tidak** nyampe Wazuh (di luar cakupan tabel exporter) |
| [**Sentinel WAF**](./Labs/waf/sentinel-waf/README.md) | ✅ Live | Deteksi end-to-end tervalidasi, command injection gap ditutup custom rule. **Temuan arsitektur:** rule response-phase tercatat "Blocked" di log tapi client beneran nerima konten normal — keterbatasan nginx+ModSecurity block di fase response body |

---

### EDR — LimaCharlie + MITRE Caldera

| Lab | Status | Temuan Utama |
| :--- | :---: | :--- |
| [**Full Kill-Chain Validation (Detection-only)**](./Labs/edr/limacharlie/Detection/README.md) | ✅ Done | Validasi visibilitas EDR dari initial access (supply chain compromise via `mini-automation-server`) sampai C2, pake MITRE Caldera sebagai adversary emulation |
| [**Detection & Response — Kill-Chain Re-Run**](<./Labs/edr/limacharlie/Detection&Response/README.md>) | ✅ Done | Re-run full kill-chain dengan 3 custom D&R response rule (kill process) + FIM live sebelum serangan dimulai. `nohup`-kill confirmed live; jalur persistence via `systemd` lolos (gap, dicatat buat lanjutan) |

---

### SOC Automation — AI+RAG Triage & Correlation

| Lab | Status | Temuan Utama |
| :--- | :---: | :--- |
| [**Fase 1 — Ticketing + Notification with AI+RAG Triage**](./Labs/soc-automation/fase-1-ai-rag-triage/README.md) | ✅ Done | Pipeline Wazuh → n8n → Jira + Discord dengan AI+RAG triage sebelum ticket dibuat. Automation (priority mapping, notifikasi) confirmed reliable; akurasi mapping MITRE ATT&CK dari AI+RAG masih item pengembangan (lihat Fase 2) |
| [**Fase 2 — Full Chain Detection (Correlation): AI Lokal vs Claude Code CLI**](./Labs/soc-automation/fase-2-correlation/README.md) | ✅ Done | Cross-check manual ke Wazuh SIEM confirmed: AI bisa bedain alert "normal" vs "true positive" lewat rekonstruksi raw audit log |

---

### NIDS/NIPS — Suricata (pfSense)

| Lab | Status | Temuan Utama |
| :--- | :---: | :--- |
| [**Lab NIDS/NIPS Suricata**](./Labs/nids-nips/README.md) | ✅ Done | Suricata di-upgrade dari IDS-only ke **Inline IPS Mode** (`drop` beneran blok paket). 5 fase: deteksi scan, blokir scan, serangan web, web recon, anomali outbound — semua Gate passed. 7 gap/PR ditemukan & ditutup (SQLi boolean-based, XSS reflected GET, UA scanner generik, redesign threshold beaconing, dll), 2 dikonfirmasi sebagai batasan desain (bukan bug): NULL/Xmas scan di-drop firewall `pf` sebelum sempat nyampe Suricata, Nikto tool asli default-nya mimicking UA browser (bukan rule yang salah) |

### Sedang Berjalan / Rencana Selanjutnya

| Komponen | Status | Keterangan |
| :--- | :---: | :--- |
| Detection Engineering — Custom Wazuh Rules (SQLi recon) | ✅ Done | Rule `100203` (`GROUP BY` probing) confirmed jalan, nutup blind spot fase recon SQLi — lihat [`sql-injection/README.md`](./Labs/web-server-attack/sql-injection/README.md#custom-detection-rule) |
| NIDS — Suricata di pfSense | ✅ Done | Engine + decoder/rule Wazuh + custom rule (SID `1000001`, `1000003`) confirmed alert end-to-end dari payload command injection asli — lihat [`pfsense-suricata-setup.md`](./Infrastructure/pfsense-suricata-setup.md) |
| auditd — Linux Audit Framework di Web-Server | ✅ Done | Nutup blind spot process execution/LOLBin (`sh`, `nc`, `mkfifo`) — custom rule `100300` confirmed alert end-to-end di Wazuh Dashboard, lihat [`web-server-auditd-setup.md`](./Infrastructure/web-server-auditd-setup.md) |
| Reverse Shell (lanjutan Command Injection) | ✅ Done | Berhasil dapet shell interaktif via LOLBin (mkfifo + nc); confirmed gak ke-detect Wazuh sama sekali (proses maupun koneksi network) |
| CSP Report-Only + Custom Wazuh Rule (`100403`-`100408`) | ✅ Done | Nutup blind spot XSS replay & DOM XSS fragment lewat browser-side violation reporting — lihat [`web-server-csp-setup.md`](./Infrastructure/web-server-csp-setup.md) |
| FIM/syscheck — File Integrity Monitoring di Web-Server | ✅ Done | Nangkep file baru di direktori upload (`realtime` + `whodata`), confirmed jadi sinyal independen di lab File Upload (rule `554`) — lihat [`web-server-fim-setup.md`](./Infrastructure/web-server-fim-setup.md) |
| pfSense — WireGuard Remote Access (M1 → Lab) | ✅ Done | Akses WebGUI pfSense + network LAN1/LAN2 langsung dari M1 (di luar firewall), rule least privilege (`→10.10.10.1:443` doang) — lihat [`pfsense-wireguard-setup.md`](./Infrastructure/pfsense-wireguard-setup.md) |
| Suricata — Upgrade Inline IPS Mode + Ruleset NIDS/NIPS Lanjutan | ✅ Done | Upgrade dari IDS-only ke Inline IPS Mode (`drop` beneran blok paket, bukan cuma alert) + ruleset scan/web-recon — lihat [`suricata-nids-nips/README.md`](./Infrastructure/suricata-nids-nips/README.md) dan [`Labs/nids-nips/README.md`](./Labs/nids-nips/README.md) |
| **Pyramid of Pain** (representasi IOC dari lab-lab lain) | ⏳ Planning | Baru folder level `Hash/`+`Ip/` yang dibuat (di [`Labs/pyramid-of-pain/`](./Labs/pyramid-of-pain/README.md)), isinya belum diisi — nunggu IOC nyata dari lab lain, bukan spekulasi |
| Integrasi Wazuh → Ollama (alert forwarding) + AI+RAG lanjutan | ⏳ Pending | Fase 1 (ticketing+notification) & Fase 2 (correlation) udah selesai (lihat section SOC Automation di atas) — lanjutan berikutnya belum didefinisikan |

---

## 📂 Repository Structure

Repo ini dibagi menjadi beberapa folder utama untuk merapikan aset lab:

```text
blue-team-soc-labs/
├── Infrastructure/              # Setup docs: network topology, Wazuh, Ollama.
│   ├── asset/                   # Screenshots & diagram jaringan.
│   ├── network-topology.md      # Topologi jaringan lab lengkap.
│   ├── wazuh-setup.md           # Panduan instalasi Wazuh All-in-One.
│   └── ollama-installation.md   # Panduan instalasi Ollama + model stack.
├── Labs/                        # Skenario lab spesifik (Writeup, steps, & attack simulations).
├── Detection-Engineer/          # Custom rules Wazuh, Sigma rules, dan Yara rules.
├── Incident-Response/           # SOP, Playbooks, dan template Incident Report.
├── AI-Rag-Integration/          # Script Python dan pipeline RAG untuk Ollama.
│   ├── ingest-thm.py            # Ingest TryHackMe writeups (MD/PDF).
│   ├── ingest-yara.py           # Ingest YARA rules.
│   ├── ingest-yml.py            # Ingest Sigma rules.
│   ├── ingest-mitre.py          # Ingest MITRE ATT&CK (STIX/JSON).
│   ├── ingest-cve.py            # Ingest CVE database (JSON v5).
│   ├── requirements.txt         # Python dependencies.
│   └── README.md                # Dokumentasi lengkap pipeline RAG.
└── README.md                    # File yang sedang kamu baca ini.