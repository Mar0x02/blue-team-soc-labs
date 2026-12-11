#!/usr/bin/env python3
import sys
import json
import os
import shutil
import subprocess
import datetime

YARA_RULE = "/var/ossec/active-response/bin/webshell-b374k.yar"
LOGFILE = "/var/log/yara-scan.log"
QUARANTINE_DIR = "/var/ossec/quarantine"


def main():
    # shortcut: execd kirim 1 baris JSON lalu biarin pipe stdin terbuka (gak ngirim EOF),
    # jadi baca satu baris (readline) - json.load(sys.stdin) bakal ngeblok selamanya nunggu EOF yang gak pernah dateng
    line = sys.stdin.readline()
    alert = json.loads(line)
    file_path = alert["parameters"]["alert"]["syscheck"]["path"]

    result = subprocess.run(
        ["/usr/bin/yara", YARA_RULE, file_path],
        capture_output=True,
        text=True,
    )

    if result.stdout.strip():
        rule_name = result.stdout.split()[0]
        # shortcut: file_path dibersihin dari newline biar gak bisa dipake log injection lewat nama file
        safe_path = file_path.replace("\n", "").replace("\r", "")
        timestamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # shortcut: quarantine cuma move+chmod 000 (gak ada decrypt/encrypt), cukup buat lab ini - file masih bisa dibaca forensik via root
        os.makedirs(QUARANTINE_DIR, mode=0o700, exist_ok=True)
        quarantine_name = timestamp.replace(":", "") + "_" + os.path.basename(file_path)
        quarantine_path = os.path.join(QUARANTINE_DIR, quarantine_name)
        shutil.move(file_path, quarantine_path)
        os.chmod(quarantine_path, 0o000)

        with open(LOGFILE, "a") as f:
            f.write(f"{timestamp} yara_match rule={rule_name} file={safe_path} quarantined={quarantine_path}\n")


if __name__ == "__main__":
    main()
