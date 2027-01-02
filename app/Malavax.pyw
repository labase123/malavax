# -*- coding: utf-8 -*-
"""Malavax 2.3 - antivirus, blindage réseau et outils de sécurité pour Windows.

Copyright (C) 2026 Les contributeurs de Malavax

Ce programme est un logiciel libre : vous pouvez le redistribuer et/ou le modifier
selon les termes de la GNU General Public License version 3 ou ultérieure,
publiée par la Free Software Foundation. Il est distribué SANS AUCUNE GARANTIE.
Voir le fichier LICENSE. Crédits des règles et données utilisées : CREDITS.md.
"""
"""
Malavax - petit antivirus en ligne de commande pour Windows (fonctionne aussi sous Linux/macOS).

Fonctions :
  - Detection par signatures (empreintes SHA-256 de malwares connus)
  - Detection heuristique (double extension, scripts obfusques, executables dans des dossiers a risque)
  - Quarantaine (deplacement + neutralisation, jamais de suppression automatique)
  - Restauration depuis la quarantaine
  - Import de listes d'empreintes (ex. export SHA-256 de MalwareBazaar)

Utilisation :
  python antivirus.py scan C:\\Users\\Moi\\Downloads
  python antivirus.py scan C:\\Users\\Moi\\Downloads --quarantine
  python antivirus.py import liste_sha256.txt
  python antivirus.py list-quarantine
  python antivirus.py restore <id>
  python antivirus.py test          (cree un fichier de test EICAR inoffensif)
"""

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import uuid
from pathlib import Path

def _base_dir():
    env = os.environ.get("MALAVAX_HOME") or os.environ.get("MINIAV_HOME")
    if env:
        return Path(env)
    new, old = Path.home() / ".malavax", Path.home() / ".miniav"
    if old.exists() and not new.exists():
        try:
            old.rename(new)          # reprise des réglages et de la quarantaine de Malavax
        except OSError:
            return old
    return new


BASE_DIR = _base_dir()
SIG_FILE = BASE_DIR / "signatures.txt"
QUAR_DIR = BASE_DIR / "quarantine"
QUAR_INDEX = QUAR_DIR / "index.json"
LOG_DIR = BASE_DIR / "logs"

MAX_HEURISTIC_READ = 2 * 1024 * 1024  # on lit au plus 2 Mo pour l'analyse de contenu
CHUNK = 1024 * 1024

# Chaine de test EICAR (standard du secteur, totalement inoffensive).
# Decoupee pour que ce script ne soit pas lui-meme signale par Windows Defender.
EICAR = ("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()

EXEC_EXT = {".exe", ".scr", ".com", ".pif", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
            ".wsf", ".wsh", ".ps1", ".hta", ".msi", ".dll", ".lnk", ".jar"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg",
           ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".zip", ".rar"}
SCRIPT_EXT = {".ps1", ".vbs", ".vbe", ".js", ".jse", ".bat", ".cmd", ".hta", ".wsf"}

# Motifs frequents dans les scripts malveillants (chacun ajoute un score)
SCRIPT_PATTERNS = [
    (rb"(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}", 3, "PowerShell avec commande encodee"),
    (rb"(?i)frombase64string", 2, "Decodage Base64"),
    (rb"(?i)invoke-expression|\biex\s*\(", 2, "Execution dynamique (IEX)"),
    (rb"(?i)downloadstring|downloadfile|invoke-webrequest|net\.webclient", 2, "Telechargement depuis Internet"),
    (rb"(?i)-w(indowstyle)?\s+hidden", 2, "Fenetre cachee"),
    (rb"(?i)set-mppreference.*-disable", 4, "Tentative de desactiver Windows Defender"),
    (rb"(?i)vssadmin.*delete\s+shadows", 5, "Suppression des copies de sauvegarde (typique ransomware)"),
    (rb"(?i)wscript\.shell", 1, "Objet WScript.Shell"),
    (rb"(?i)currentversion\\run", 2, "Ecriture dans le demarrage automatique"),
    (rb"(?i)bcdedit.*recoveryenabled\s+no", 4, "Desactivation de la recuperation Windows"),
]

RISKY_DIRS = ["\\appdata\\local\\temp\\", "\\start menu\\programs\\startup\\",
              "/tmp/", "\\windows\\temp\\", "\\$recycle.bin\\"]

HEURISTIC_THRESHOLD = 4


# ---------------------------------------------------------------- utilitaires
def ensure_dirs():
    for d in (BASE_DIR, QUAR_DIR, LOG_DIR):
        d.mkdir(parents=True, exist_ok=True)
    if not SIG_FILE.exists():
        SIG_FILE.write_text("# Une empreinte SHA-256 par ligne, optionnellement suivie d'un nom\n"
                            "# Exemple : <sha256> Trojan.Exemple\n", encoding="utf-8")


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def load_signatures() -> dict:
    sigs = {}
    if SIG_FILE.exists():
        for line in SIG_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(maxsplit=1)
            if re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
                sigs[parts[0].lower()] = parts[1] if len(parts) > 1 else "Malware.Connu"
    return sigs


def load_index() -> dict:
    if QUAR_INDEX.exists():
        return json.loads(QUAR_INDEX.read_text(encoding="utf-8"))
    return {}


def save_index(idx: dict):
    QUAR_INDEX.write_text(json.dumps(idx, indent=2, ensure_ascii=False), encoding="utf-8")


# ---------------------------------------------------------------- analyse
def heuristic_check(path: Path, head: bytes):
    score, reasons = 0, []
    name = path.name.lower()
    suffixes = [s.lower() for s in path.suffixes]

    # Double extension : facture.pdf.exe
    if len(suffixes) >= 2 and suffixes[-1] in EXEC_EXT and suffixes[-2] in DOC_EXT:
        score += 4
        reasons.append(f"Double extension trompeuse ({''.join(suffixes[-2:])})")

    # Caracteres d'inversion Unicode (RTLO) dans le nom
    if "\u202e" in path.name:
        score += 5
        reasons.append("Nom de fichier avec inversion Unicode (RTLO)")

    # Executable deguise : contenu PE mais extension de document
    if head[:2] == b"MZ" and suffixes and suffixes[-1] in DOC_EXT:
        score += 5
        reasons.append("Executable Windows deguise en document")

    # Executable dans un dossier a risque
    low = str(path).lower().replace("/", "\\") if os.name == "nt" else str(path).lower()
    if suffixes and suffixes[-1] in EXEC_EXT and any(d in low for d in RISKY_DIRS):
        score += 2
        reasons.append("Executable dans un dossier temporaire ou de demarrage")

    # Analyse du contenu des scripts
    if suffixes and suffixes[-1] in SCRIPT_EXT:
        for pattern, pts, label in SCRIPT_PATTERNS:
            if re.search(pattern, head):
                score += pts
                reasons.append(label)

    return score, reasons


def scan_file(path: Path, sigs: dict):
    """Retourne (verdict, details) ou None si propre."""
    try:
        with open(path, "rb") as f:
            head = f.read(MAX_HEURISTIC_READ)
    except (PermissionError, OSError) as e:
        return ("ERREUR", str(e))

    if EICAR in head[:256]:
        return ("MALWARE", "EICAR-Test-File (fichier de test, inoffensif)")

    try:
        digest = sha256_of(path)
    except (PermissionError, OSError) as e:
        return ("ERREUR", str(e))
    if digest in sigs:
        return ("MALWARE", f"{sigs[digest]} (sha256 {digest[:16]}...)")

    score, reasons = heuristic_check(path, head)
    if score >= HEURISTIC_THRESHOLD:
        return ("SUSPECT", f"score {score} : " + "; ".join(reasons))
    return None


def iter_files(target: Path):
    if target.is_file():
        yield target
        return
    for root, dirs, files in os.walk(target, onerror=lambda e: None):
        # ne pas rescanner notre propre quarantaine
        dirs[:] = [d for d in dirs if Path(root, d).resolve() != QUAR_DIR.resolve()]
        for fn in files:
            yield Path(root, fn)


# ---------------------------------------------------------------- quarantaine
def quarantine(path: Path, reason: str) -> str:
    qid = uuid.uuid4().hex[:10]
    dest = QUAR_DIR / f"{qid}.quarantine"
    data = path.read_bytes()
    # Neutralisation simple : XOR, pour que le fichier ne soit plus executable tel quel
    dest.write_bytes(bytes(b ^ 0xA5 for b in data))
    path.unlink()
    idx = load_index()
    idx[qid] = {"original": str(path.resolve()), "reason": reason,
                "date": dt.datetime.now().isoformat(timespec="seconds")}
    save_index(idx)
    return qid


def restore(qid: str):
    idx = load_index()
    if qid not in idx:
        print(f"Aucun element en quarantaine avec l'id {qid}.")
        return
    entry = idx[qid]
    src = QUAR_DIR / f"{qid}.quarantine"
    dest = Path(entry["original"])
    if dest.exists():
        dest = dest.with_name(dest.stem + "_restaure" + dest.suffix)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(bytes(b ^ 0xA5 for b in src.read_bytes()))
    src.unlink()
    del idx[qid]
    save_index(idx)
    print(f"Restaure : {dest}")


# ---------------------------------------------------------------- commandes
def cmd_scan(args):
    sigs = load_signatures()
    target = Path(args.path).expanduser()
    if not target.exists():
        print(f"Chemin introuvable : {target}")
        return 2

    print(f"Malavax - analyse de {target} ({len(sigs)} signatures chargees)\n")
    count, findings, errors = 0, [], 0
    for f in iter_files(target):
        count += 1
        if count % 500 == 0:
            print(f"  ... {count} fichiers analyses", flush=True)
        res = scan_file(f, sigs)
        if not res:
            continue
        verdict, detail = res
        if verdict == "ERREUR":
            errors += 1
            continue
        line = f"[{verdict}] {f}\n           -> {detail}"
        if args.quarantine and (verdict == "MALWARE" or args.include_suspects):
            try:
                qid = quarantine(f, detail)
                line += f"\n           -> mis en quarantaine (id {qid})"
            except OSError as e:
                line += f"\n           -> echec de la quarantaine : {e}"
        print(line)
        findings.append(line)

    summary = (f"\nTermine : {count} fichiers, "
               f"{sum('[MALWARE]' in x for x in findings)} malware(s), "
               f"{sum('[SUSPECT]' in x for x in findings)} suspect(s), "
               f"{errors} illisible(s).")
    print(summary)

    log = LOG_DIR / f"scan_{dt.datetime.now():%Y%m%d_%H%M%S}.txt"
    log.write_text(f"Analyse de {target}\n\n" + "\n".join(findings) + summary, encoding="utf-8")
    print(f"Rapport : {log}")
    return 1 if findings else 0


def cmd_import(args):
    src = Path(args.file).expanduser()
    existing = load_signatures()
    added = 0
    with open(SIG_FILE, "a", encoding="utf-8") as out:
        for line in src.read_text(encoding="utf-8", errors="ignore").splitlines():
            m = re.search(r"\b([0-9a-fA-F]{64})\b", line)
            if m and m.group(1).lower() not in existing:
                h = m.group(1).lower()
                out.write(f"{h} {args.name}\n")
                existing[h] = args.name
                added += 1
    print(f"{added} nouvelle(s) signature(s) ajoutee(s). Total : {len(existing)}.")


def cmd_list(_args):
    idx = load_index()
    if not idx:
        print("La quarantaine est vide.")
    for qid, e in idx.items():
        print(f"{qid}  {e['date']}  {e['original']}\n            {e['reason']}")


def cmd_test(_args):
    p = Path.cwd() / "eicar_test.txt"
    p.write_bytes(EICAR)
    print(f"Fichier de test cree : {p}\n"
          f"Lancez : python antivirus.py scan \"{p}\"\n"
          "(Windows Defender peut aussi le detecter et le supprimer : c'est normal.)")


def main():
    ensure_dirs()
    ap = argparse.ArgumentParser(description="Malavax - petit antivirus en ligne de commande")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="Analyser un fichier ou un dossier")
    s.add_argument("path")
    s.add_argument("--quarantine", action="store_true", help="Mettre en quarantaine les malwares")
    s.add_argument("--include-suspects", action="store_true",
                   help="Avec --quarantine, isoler aussi les fichiers suspects")
    s.set_defaults(func=cmd_scan)

    i = sub.add_parser("import", help="Importer une liste d'empreintes SHA-256")
    i.add_argument("file")
    i.add_argument("--name", default="Malware.Importe", help="Nom donne aux signatures importees")
    i.set_defaults(func=cmd_import)

    l = sub.add_parser("list-quarantine", help="Lister la quarantaine")
    l.set_defaults(func=cmd_list)

    r = sub.add_parser("restore", help="Restaurer un fichier de la quarantaine")
    r.add_argument("id")
    r.set_defaults(func=lambda a: restore(a.id))

    t = sub.add_parser("test", help="Creer un fichier de test EICAR")
    t.set_defaults(func=cmd_test)

    args = ap.parse_args()
    sys.exit(args.func(args) or 0)



# ================================================================ BLINDAGE (anti-attaques réseau)
import base64
import subprocess

IS_WIN = os.name == "nt"
NOWIN = 0x08000000 if IS_WIN else 0  # CREATE_NO_WINDOW


def ps(cmd, timeout=25):
    """Exécute une commande PowerShell (sans fenêtre) et renvoie sa sortie texte."""
    if not IS_WIN:
        return None
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd],
                           capture_output=True, text=True, timeout=timeout, creationflags=NOWIN)
        return r.stdout.strip()
    except Exception:
        return None


def reg_get(path, name):
    if not IS_WIN:
        return None
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
            return winreg.QueryValueEx(k, name)[0]
    except OSError:
        return None


def run_elevated(commands):
    """Lance les corrections dans UNE seule fenêtre admin (une seule demande UAC)."""
    script = "$ErrorActionPreference='SilentlyContinue'\n" + "\n".join(commands)
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    outer = (f"Start-Process powershell -Verb RunAs -WindowStyle Hidden -Wait "
             f"-ArgumentList '-NoProfile','-EncodedCommand','{enc}'")
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", outer],
                       timeout=180, creationflags=NOWIN)
        return True
    except Exception:
        return False


RISKY_PORTS = {21: "FTP", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB (partage)",
               3389: "Bureau à distance", 5900: "VNC", 5985: "WinRM", 22: "SSH"}

# Chaque contrôle : (id, titre, pourquoi c'est important, fonction de test, commande de correction)
# La fonction renvoie (etat, detail) avec etat = "ok" | "bad" | "warn" | "na"


def third_party(kind):
    """Nom des antivirus / pare-feu tiers enregistrés dans Windows (McAfee, Norton…)."""
    out = ps(f"(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName {kind} | "
             "Where-Object {$_.displayName -notmatch 'Defender|Windows'}).displayName -join ', '")
    return out or ""


def chk_firewall():
    out = ps("(Get-NetFirewallProfile | Where-Object {-not $_.Enabled}).Name -join ', '")
    if out is None:
        return "na", "Disponible uniquement sous Windows"
    if out == "":
        return "ok", "Pare-feu Windows activé sur tous les profils"
    other = third_party("FirewallProduct")
    if other:
        return "ok", f"Pare-feu géré par {other}"
    return "bad", f"Désactivé : {out}"


def chk_defender():
    other = third_party("AntiVirusProduct") if IS_WIN else ""
    if other:
        return "ok", f"Protégé par {other} (Defender passe en veille, c'est normal)"
    out = ps("$s=Get-MpComputerStatus; \"$($s.RealTimeProtectionEnabled);$($s.AntivirusSignatureAge)\"")
    if not out or ";" not in out:
        return "na", "État de Defender introuvable"
    rt, age = out.split(";")
    if rt != "True":
        return "bad", "Protection en temps réel désactivée"
    if age.isdigit() and int(age) > 3:
        return "warn", f"Signatures vieilles de {age} jours"
    return "ok", "Protection en temps réel active"


def chk_smb1():
    out = ps("(Get-SmbServerConfiguration).EnableSMB1Protocol")
    if out is None:
        return "na", "Disponible uniquement sous Windows"
    return ("bad", "SMBv1 activé (faille EternalBlue)") if out == "True" else ("ok", "SMBv1 désactivé")


def chk_rdp():
    v = reg_get(r"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections")
    if v is None:
        return "na", "Disponible uniquement sous Windows"
    return ("ok", "Bureau à distance fermé") if v == 1 else ("bad", "Bureau à distance ouvert")


def chk_llmnr():
    if not IS_WIN:
        return "na", "Disponible uniquement sous Windows"
    v = reg_get(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient", "EnableMulticast")
    return ("ok", "LLMNR désactivé") if v == 0 else ("bad", "LLMNR actif (vol de mots de passe par Responder)")


def chk_netbios():
    out = ps("(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | "
             "Where-Object {$_.TcpipNetbiosOptions -ne 2}).Count")
    if out is None:
        return "na", "Disponible uniquement sous Windows"
    return ("ok", "NetBIOS désactivé") if out in ("0", "") else ("warn", "NetBIOS actif sur une carte réseau")


def chk_guest():
    out = ps("(Get-LocalUser | Where-Object {$_.SID -like '*-501'}).Enabled")
    if out is None:
        return "na", "Disponible uniquement sous Windows"
    return ("bad", "Compte Invité activé") if out == "True" else ("ok", "Compte Invité désactivé")


def chk_uac():
    v = reg_get(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", "EnableLUA")
    if v is None:
        return "na", "Disponible uniquement sous Windows"
    return ("ok", "Contrôle de compte (UAC) actif") if v == 1 else ("bad", "UAC désactivé")


def chk_updates():
    out = ps("((Get-Date) - (Get-HotFix | Sort-Object InstalledOn -Descending | "
             "Select-Object -First 1).InstalledOn).Days")
    if not out or not out.lstrip("-").isdigit():
        return "na", "Impossible de lire l'historique des mises à jour"
    d = int(out)
    if d > 45:
        return "bad", f"Dernière mise à jour il y a {d} jours"
    return "ok", f"Dernière mise à jour il y a {d} jours"


def chk_ports():
    if not IS_WIN:
        return "na", "Disponible uniquement sous Windows"
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True,
                             timeout=20, creationflags=NOWIN).stdout
    except Exception:
        return "na", "netstat indisponible"
    open_ports = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0] == "TCP" and parts[3] in ("LISTENING", "ÉCOUTE", "ECOUTE"):
            addr = parts[1]
            if addr.startswith("127.") or addr.startswith("[::1]"):
                continue
            try:
                open_ports.add(int(addr.rsplit(":", 1)[1]))
            except ValueError:
                pass
    risky = sorted(p for p in open_ports if p in RISKY_PORTS)
    if not risky:
        return "ok", f"{len(open_ports)} port(s) ouvert(s), aucun port sensible exposé"
    names = ", ".join(f"{p} ({RISKY_PORTS[p]})" for p in risky)
    return "warn", f"Ports sensibles ouverts : {names} — le pare-feu doit les bloquer"


def chk_network_profile():
    out = ps("(Get-NetConnectionProfile).NetworkCategory -join ','")
    if out is None:
        return "na", "Disponible uniquement sous Windows"
    if "Private" in out or "DomainAuthenticated" in out:
        return "warn", "Réseau en mode « Privé » : le PC est visible des autres appareils"
    return "ok", "Réseau en mode « Public » : le PC est invisible sur le réseau"


SECURITY_CHECKS = [
    ("firewall", "Pare-feu",
     "Bloque les connexions entrantes : c'est la première barrière contre un scan Nmap.",
     chk_firewall, "Set-NetFirewallProfile -All -Enabled True -DefaultInboundAction Block"),
    ("defender", "Antivirus principal",
     "Defender ou votre antivirus (McAfee…) détecte en temps réel les charges Metasploit et autres malwares.",
     chk_defender, "Set-MpPreference -DisableRealtimeMonitoring $false; Update-MpSignature"),
    ("smb1", "Protocole SMBv1",
     "Ancien protocole de partage exploité par EternalBlue / WannaCry.",
     chk_smb1, "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force; "
               "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart"),
    ("rdp", "Bureau à distance (RDP)",
     "Permet de prendre le contrôle du PC à distance ; cible des attaques par force brute.",
     chk_rdp, "Set-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' "
              "-Name fDenyTSConnections -Value 1"),
    ("llmnr", "LLMNR",
     "Responder (outil de Kali) s'en sert pour voler les mots de passe Windows sur le réseau local.",
     chk_llmnr, "New-Item 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' -Force | Out-Null; "
                "Set-ItemProperty 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient' "
                "-Name EnableMulticast -Value 0 -Type DWord"),
    ("netbios", "NetBIOS",
     "Autre protocole ancien utilisé par Responder pour intercepter des identifiants.",
     chk_netbios, "Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' | "
                  "ForEach-Object { Invoke-CimMethod -InputObject $_ -MethodName SetTcpipNetbios "
                  "-Arguments @{TcpipNetbiosOptions=2} }"),
    ("guest", "Compte Invité",
     "Un compte sans mot de passe est une porte d'entrée facile.",
     chk_guest, "Get-LocalUser | Where-Object {$_.SID -like '*-501'} | Disable-LocalUser"),
    ("uac", "Contrôle de compte (UAC)",
     "Empêche un programme de prendre les droits administrateur sans votre accord.",
     chk_uac, "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' "
              "-Name EnableLUA -Value 1"),
    ("network", "Visibilité sur le réseau",
     "En mode Public, votre PC n'apparaît pas aux autres appareils du Wi-Fi.",
     chk_network_profile, "Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Public"),
    ("cfa", "Accès contrôlé aux dossiers",
     "Empêche les programmes inconnus (rançongiciels) de modifier Documents, Images, Bureau.",
     lambda: (("na", "Géré par " + third_party("AntiVirusProduct")) if third_party("AntiVirusProduct")
              else ("na", "Disponible uniquement sous Windows") if not IS_WIN
              else ("ok", "Activé") if cfa_state() else ("warn", "Désactivé (onglet Outils → Anti-rançongiciel)")),
     None),
    ("ports", "Ports ouverts",
     "Ce qu'un attaquant verrait en scannant votre PC.",
     chk_ports, None),
    ("updates", "Mises à jour Windows",
     "La plupart des attaques exploitent des failles déjà corrigées par Microsoft.",
     chk_updates, "OPEN:ms-settings:windowsupdate"),
]

# ================================================================ INTERFACE GRAPHIQUE
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

BG = "#0f1420"
PANEL = "#171e2e"
CARD = "#1f2840"
TEXT = "#e8ecf4"
MUTED = "#8a94ab"
ACCENT = "#2ecc8f"
ACCENT_DARK = "#24a874"
CUBE_BLUE = "#3db8ff"
WARN = "#f5a623"
DANGER = "#ef5b5b"
FONT = "Segoe UI" if os.name == "nt" else "DejaVu Sans"


def quick_scan_targets():
    home = Path.home()
    cands = [home / "Downloads", home / "Téléchargements", home / "Desktop", home / "Bureau"]
    if os.name == "nt":
        if os.environ.get("TEMP"):
            cands.append(Path(os.environ["TEMP"]))
        if os.environ.get("APPDATA"):
            cands.append(Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Startup")
    seen, out = set(), []
    for c in cands:
        try:
            r = c.resolve()
        except OSError:
            continue
        if c.exists() and r not in seen:
            seen.add(r)
            out.append(c)
    return out



# ================================================================ PROTECTION EN TEMPS RÉEL
import threading
import time

SETTINGS_FILE = BASE_DIR / "settings.json"
SKIP_EXT = {".crdownload", ".part", ".tmp", ".partial", ".download", ".opdownload"}


SETTINGS_DEFAULT = {"realtime": True, "autostart": False, "canaries": True, "auto_update": True,
                    "usb_scan": True, "context_menu": False, "dnd": False, "daily_scan": "12:30"}


def load_settings():
    try:
        return {**SETTINGS_DEFAULT, **json.loads(SETTINGS_FILE.read_text("utf-8"))}
    except Exception:
        return dict(SETTINGS_DEFAULT)


def save_settings(s):
    SETTINGS_FILE.write_text(json.dumps(s, indent=2), encoding="utf-8")


# ---------------------------------------------------------------- processus (Windows, sans dépendance)
if IS_WIN:
    import ctypes
    from ctypes import wintypes
    _psapi = ctypes.WinDLL("psapi")
    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                                wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    _k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]


def list_pids():
    if not IS_WIN:
        return set()
    arr = (wintypes.DWORD * 8192)()
    needed = wintypes.DWORD()
    if not _psapi.EnumProcesses(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(needed)):
        return set()
    return set(arr[: needed.value // ctypes.sizeof(wintypes.DWORD)])


def proc_path(pid):
    h = _k32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not h:
        return None
    try:
        buf = ctypes.create_unicode_buffer(1024)
        n = wintypes.DWORD(1024)
        if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)):
            return buf.value
    finally:
        _k32.CloseHandle(h)
    return None


def kill_pid(pid):
    if not IS_WIN:
        return False
    h = _k32.OpenProcess(0x0001, False, pid)  # PROCESS_TERMINATE
    if not h:
        return False
    try:
        return bool(_k32.TerminateProcess(h, 1))
    finally:
        _k32.CloseHandle(h)


# ---------------------------------------------------------------- démarrage automatique
RUN_KEYS = [("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
            ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
            ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
            ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]


def startup_folders():
    out = []
    if os.environ.get("APPDATA"):
        out.append(Path(os.environ["APPDATA"]) / "Microsoft/Windows/Start Menu/Programs/Startup")
    if os.environ.get("PROGRAMDATA"):
        out.append(Path(os.environ["PROGRAMDATA"]) / "Microsoft/Windows/Start Menu/Programs/StartUp")
    return [p for p in out if p.exists()]


def autostart_entries():
    """Renvoie {clé_unique: (description, commande)} des programmes lancés au démarrage."""
    entries = {}
    if not IS_WIN:
        return entries
    import winreg
    for hive_name, path in RUN_KEYS:
        hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        try:
            with winreg.OpenKey(hive, path) as k:
                i = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    entries[f"reg|{hive_name}|{path}|{name}"] = (name, str(val))
                    i += 1
        except OSError:
            pass
    for folder in startup_folders():
        for f in folder.iterdir():
            if f.name.lower() != "desktop.ini":
                entries[f"file|{f}"] = (f.name, str(f))
    return entries


def remove_autostart(key):
    kind, *rest = key.split("|")
    if kind == "file":
        p = Path(rest[0])
        quarantine(p, "Programme ajouté au démarrage")
        return True
    hive_name, path, name = rest
    if hive_name == "HKCU":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, name)
        return True
    return run_elevated([f"Remove-ItemProperty -Path 'HKLM:\\{path}' -Name '{name}'"])


def set_autostart(on):
    if not IS_WIN:
        return
    import winreg
    path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, "Malavax", 0, winreg.REG_SZ, launch_cmd(["--minimized"]))
            try:
                winreg.DeleteValue(k, "Mini" + "AV")
            except OSError:
                pass
        else:
            try:
                winreg.DeleteValue(k, "Malavax")
            except OSError:
                pass


# ---------------------------------------------------------------- ports en écoute
def listening_ports():
    """{port: pid} pour les ports TCP ouverts vers l'extérieur."""
    if not IS_WIN:
        return {}
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, text=True,
                             timeout=20, creationflags=NOWIN).stdout
    except Exception:
        return {}
    res = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5 and p[0] == "TCP" and p[3] in ("LISTENING", "ÉCOUTE", "ECOUTE"):
            if p[1].startswith("127.") or p[1].startswith("[::1]"):
                continue
            try:
                res[int(p[1].rsplit(":", 1)[1])] = int(p[4])
            except ValueError:
                pass
    return res


# ---------------------------------------------------------------- le gardien
class Guardian(threading.Thread):
    """Surveille dossiers, processus, démarrage et ports. Envoie des événements dans une file."""

    def __init__(self, events):
        super().__init__(daemon=True)
        self.events = events
        self.running = threading.Event()
        self.sigs = {}
        self.file_state, self.pending = {}, {}
        self.seen_pids, self.proc_cache = set(), {}
        self.autostart, self.ports = {}, {}
        self.ticks = 0

    def emit(self, level, title, detail, action=None):
        self.events.put(("rt_event", level, title, detail, action))

    # -- dossiers
    def _walk(self, root, depth=3):
        try:
            for e in os.scandir(root):
                if e.is_dir(follow_symlinks=False):
                    if depth > 0 and not is_own_file(e.path):
                        yield from self._walk(e.path, depth - 1)
                elif e.is_file(follow_symlinks=False) and not is_own_file(e.path):
                    yield e
        except OSError:
            return

    def _snapshot(self):
        snap = {}
        for root in quick_scan_targets():
            for i, e in enumerate(self._walk(root)):
                if i > 20000:
                    break
                try:
                    st = e.stat()
                    snap[e.path] = (st.st_mtime, st.st_size)
                except OSError:
                    pass
        return snap

    def check_files(self):
        snap = self._snapshot()
        now = time.time()
        for path, sig in snap.items():
            if self.file_state.get(path) != sig:
                self.pending[path] = (sig, now)
        self.file_state = snap
        for path, (sig, since) in list(self.pending.items()):
            if snap.get(path) is None:
                self.pending.pop(path)
                continue
            if snap[path] != sig:          # le fichier est encore en cours d'écriture
                self.pending[path] = (snap[path], now)
                continue
            if now - since < 1.5 or Path(path).suffix.lower() in SKIP_EXT:
                continue
            self.pending.pop(path)
            res = scan_file(Path(path), self.sigs)
            if not res or res[0] == "ERREUR":
                continue
            verdict, detail = res
            if verdict == "MALWARE":
                try:
                    quarantine(Path(path), detail)
                    self.emit("danger", "Menace bloquée", f"{Path(path).name} — {detail}")
                except OSError as e:
                    self.emit("danger", "Menace détectée (non isolée)", f"{path} — {e}")
            else:
                self.emit("warn", "Fichier suspect", f"{Path(path).name} — {detail}",
                          ("quarantine", path, detail))

    # -- processus
    def check_processes(self, first=False):
        pids = list_pids()
        for pid in pids - self.seen_pids:
            if first:
                continue
            exe = proc_path(pid)
            if not exe:
                continue
            try:
                mt = os.path.getmtime(exe)
            except OSError:
                continue
            cached = self.proc_cache.get(exe)
            if cached and cached[0] == mt:
                res = cached[1]
            else:
                res = scan_file(Path(exe), self.sigs)
                self.proc_cache[exe] = (mt, res)
            if not res or res[0] == "ERREUR":
                continue
            verdict, detail = res
            if verdict == "MALWARE":
                killed = kill_pid(pid)
                time.sleep(0.3)
                try:
                    quarantine(Path(exe), detail)
                    q = "mis en quarantaine"
                except OSError:
                    q = "fichier non isolé"
                self.emit("danger", "Programme malveillant stoppé" if killed else "Programme malveillant",
                          f"{Path(exe).name} (PID {pid}) — {q}")
            else:
                self.emit("warn", "Programme suspect lancé", f"{Path(exe).name} — {detail}",
                          ("kill", pid, exe, detail))
        self.seen_pids = pids

    # -- démarrage automatique (persistance)
    def check_autostart(self, first=False):
        cur = autostart_entries()
        if not first:
            for key, (name, cmd) in cur.items():
                if key not in self.autostart and name not in ("Malavax", "Mini" + "AV"):
                    self.emit("warn", "Nouveau programme au démarrage",
                              f"{name} → {cmd[:120]}", ("autostart", key))
        self.autostart = cur

    # -- ports
    def check_ports(self, first=False):
        cur = listening_ports()
        if not first:
            for port, pid in cur.items():
                if port not in self.ports:
                    exe = proc_path(pid) if IS_WIN else None
                    who = Path(exe).name if exe else f"PID {pid}"
                    level = "danger" if port in RISKY_PORTS else "warn"
                    self.emit(level, "Nouveau port ouvert sur le réseau",
                              f"Port {port} ouvert par {who}", ("kill", pid, exe or "", "port"))
        self.ports = cur

    def run(self):
        self.sigs = load_signatures()
        self.file_state = self._snapshot()
        self.check_processes(first=True)
        self.check_autostart(first=True)
        self.check_ports(first=True)
        self.events.put(("rt_ready",))
        while True:
            if not self.running.wait(1):
                continue
            self.ticks += 1
            try:
                self.check_processes()
                if self.ticks % 2 == 0:
                    self.check_files()
                if self.ticks % 5 == 0:
                    self.check_autostart()
                if self.ticks % 10 == 0:
                    self.check_ports()
                if self.ticks % 300 == 0:
                    self.sigs = load_signatures()
            except Exception as e:  # le gardien ne doit jamais s'arrêter
                self.events.put(("rt_error", str(e)))
            time.sleep(0.5)



# ================================================================ MOTEUR v2 : signatures, YARA, archives, macros
import io
import socket
import threading
import urllib.request
import zipfile

APP_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent
RULES_DIR = APP_DIR / "regles"                 # règles fournies avec Malavax (signature-base)
UPD_DIR = BASE_DIR / "regles_maj"              # règles téléchargées par la mise à jour
MB_FILE = BASE_DIR / "malwarebazaar.txt"
VEILLE_DIR = BASE_DIR / "veille"               # règles de veille publiées par le projet Malavax
VEILLE_YAR = VEILLE_DIR / "malavax-veille.yar"
VEILLE_HASH = VEILLE_DIR / "malavax-veille-hashes.txt"
YARA_EXT = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
MAX_YARA_SIZE = 50 * 1024 * 1024
MAX_ZIP_SIZE = 100 * 1024 * 1024

_yara_lock = threading.Lock()
_yara_rules = None
YARA_STATE = {"text": "pas encore chargé", "files": 0}
_sig_cache = {"key": None, "data": None}
_c2_cache = None


def _rules_root():
    return UPD_DIR if (UPD_DIR / "yara").exists() else RULES_DIR


def get_yara():
    """Charge (et compile une seule fois) les règles YARA. Renvoie None si indisponible."""
    global _yara_rules
    with _yara_lock:
        if _yara_rules is not None:
            return _yara_rules or None
        try:
            import yara
        except ImportError:
            _yara_rules = False
            YARA_STATE["text"] = "module yara-python non installé"
            return None
        src = _rules_root() / "yara"
        files = sorted(src.glob("*.yar")) + sorted(src.glob("*.yara")) if src.exists() else []
        if files and VEILLE_YAR.exists():
            files.append(VEILLE_YAR)
        if not files:
            _yara_rules = False
            YARA_STATE["text"] = "aucune règle trouvée (dossier « regles » manquant)"
            return None
        cache = BASE_DIR / ("regles_maj.yarc" if src.parent == UPD_DIR else "regles_base.yarc")
        newest = max(f.stat().st_mtime for f in files)
        if cache.exists() and cache.stat().st_mtime > newest:
            try:
                _yara_rules = yara.load(str(cache))
                YARA_STATE.update(text=f"{len(files)} fichiers de règles actifs", files=len(files))
                return _yara_rules
            except Exception:
                pass
        good = {}
        for f in files:
            try:
                yara.compile(filepath=str(f), externals=YARA_EXT)
                good[f.name] = str(f)
            except Exception:
                pass
        try:
            _yara_rules = yara.compile(filepaths=good, externals=YARA_EXT)
            _yara_rules.save(str(cache))
            YARA_STATE.update(text=f"{len(good)} fichiers de règles actifs", files=len(good))
        except Exception as e:
            _yara_rules = False
            YARA_STATE["text"] = f"erreur de compilation : {e}"
            return None
        return _yara_rules


def reset_yara():
    global _yara_rules
    with _yara_lock:
        _yara_rules = None


def _meta_score(meta):
    v = meta.get("score", 70)
    try:
        return int(v)
    except (TypeError, ValueError):
        return 70


def yara_check(rules, path=None, data=None, name=""):
    ext = {**YARA_EXT, "filename": name, "filepath": str(path or name),
           "extension": Path(name).suffix.lower()}
    try:
        m = (rules.match(filepath=str(path), externals=ext, timeout=20) if data is None
             else rules.match(data=data, externals=ext, timeout=20))
    except Exception:
        return None
    best = None
    for x in m:
        sc = _meta_score(x.meta)
        if best is None or sc > best[0]:
            best = (sc, x)
    if not best or best[0] < 60:
        return None
    sc, x = best
    author = x.meta.get("author", "inconnu")
    source = "veille Malavax" if x.namespace == VEILLE_YAR.name else "signature-base"
    detail = f"Règle YARA {x.rule} (auteur : {author}, {source}, score {sc})"
    return ("MALWARE" if sc >= 80 else "SUSPECT", detail)


# ---------------------------------------------------------------- signatures (MD5 / SHA-1 / SHA-256)
def _sig_sources():
    root = _rules_root()
    return [SIG_FILE, root / "iocs" / "hash-iocs.txt", MB_FILE, VEILLE_HASH]


def load_signatures() -> dict:
    srcs = [p for p in _sig_sources() if p.exists()]
    key = tuple((str(p), p.stat().st_mtime) for p in srcs)
    if _sig_cache["key"] == key:
        return _sig_cache["data"]
    sigs = {}
    for p in srcs:
        default = {"hash-iocs.txt": "signature-base", "malwarebazaar.txt": "MalwareBazaar",
                   VEILLE_HASH.name: "Veille Malavax"}.get(
            p.name, "Malware.Connu")
        for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = re.split(r"[;\s]+", line, maxsplit=1)
            h = parts[0].lower()
            if re.fullmatch(r"[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}", h):
                name = parts[1].strip() if len(parts) > 1 and parts[1].strip() else default
                sigs[h] = name[:80]
    _sig_cache.update(key=key, data=sigs)
    return sigs


def hashes_of_bytes(data):
    return (hashlib.md5(data).hexdigest(), hashlib.sha1(data).hexdigest(),
            hashlib.sha256(data).hexdigest())


def hashes_of_file(path):
    m, s1, s2 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            m.update(block)
            s1.update(block)
            s2.update(block)
    return m.hexdigest(), s1.hexdigest(), s2.hexdigest()


def load_c2():
    """Domaines et IP de serveurs pirates connus (signature-base)."""
    global _c2_cache
    if _c2_cache is None:
        out = set()
        p = _rules_root() / "iocs" / "c2-iocs.txt"
        if p.exists():
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    out.add(line.split(";")[0].strip().lower())
        _c2_cache = out
    return _c2_cache


# ---------------------------------------------------------------- fichiers de Malavax lui-même (jamais analysés)
RULE_EXT = {".yar", ".yara", ".yarc"}


def _own_roots():
    roots = []
    for r in (RULES_DIR, BASE_DIR):
        try:
            roots.append(r.resolve())
        except OSError:
            pass
    return roots


def is_own_file(path):
    """Vrai pour les règles, listes d'indicateurs, quarantaine et réglages de Malavax :
    ils contiennent volontairement des « portraits » de malwares et déclencheraient de fausses alertes."""
    p = Path(path)
    if p.suffix.lower() in RULE_EXT:
        return True
    try:
        rp = p.resolve()
    except OSError:
        return False
    if any(rp == r or r in rp.parents for r in _own_roots()):
        return True
    return _is_other_copy_list(rp)


def _is_other_copy_list(rp):
    """Listes d'indicateurs (texte) d'une AUTRE copie de Malavax (ancien dossier, « Malavax 2 »…) :
    Malavax\\regles\\iocs\\*.txt à côté de Malavax.pyw ou Malavax.exe. Sans cela, ces listes
    déclenchaient une fausse alerte et l'utilisateur risquait de les supprimer."""
    try:
        if rp.suffix.lower() != ".txt" or rp.parent.name.lower() != "iocs":
            return False
        regles = rp.parent.parent
        if regles.name.lower() != "regles":
            return False
        app = regles.parent
        return (app / "Malavax.pyw").is_file() or (app / "Malavax.exe").is_file()
    except OSError:
        return False


def iter_files(target: Path):
    if target.is_file():
        if not is_own_file(target):
            yield target
        return
    for root, dirs, files in os.walk(target, onerror=lambda e: None):
        dirs[:] = [d for d in dirs if not is_own_file(Path(root, d))]
        for fn in files:
            f = Path(root, fn)
            if not is_own_file(f):
                yield f


# ---------------------------------------------------------------- heuristiques supplémentaires
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
MACRO_AUTOEXEC = re.compile(rb"(?i)auto_?open|document_open|workbook_open|autoexec|auto_close")
MACRO_DANGER = re.compile(rb"(?i)shell|wscript|urldownloadtofile|createobject|powershell|"
                          rb"xmlhttp|adodb\.stream|virtualalloc|rtlmovememory")
LNK_DANGER = [s.encode("utf-16-le") for s in
              ("powershell", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "certutil",
               "bitsadmin", "regsvr32")]


LNK_TOOLS = ("powershell", "pwsh", "cmd.exe", "mshta", "wscript", "cscript", "rundll32", "certutil",
             "bitsadmin", "regsvr32")
LNK_ARGS = re.compile(r"-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}|-w(indowstyle)?\s+hidden|\biex\b|invoke-expression|"
                      r"downloadstring|downloadfile|invoke-webrequest|https?://|frombase64|-exec(utionpolicy)?\s+bypass|"
                      r"-nop\b|\s/c\s|javascript:|vbscript:")


def lnk_is_suspicious(head):
    """Un raccourci vers PowerShell ou l'invite de commandes est normal (menu Démarrer, Win+X).
    Il devient suspect seulement s'il passe des options typiques des attaques."""
    txt = (head.decode("utf-16-le", "ignore") + " " + head[1:].decode("utf-16-le", "ignore") + " " +
           head.decode("latin-1", "ignore")).lower()
    return any(t in txt for t in LNK_TOOLS) and bool(LNK_ARGS.search(txt))


def macro_analysis(data):
    score, reasons = 2, ["Document Office avec macros"]
    if MACRO_AUTOEXEC.search(data):
        score += 2
        reasons.append("Macro qui se lance toute seule à l'ouverture")
    if MACRO_DANGER.search(data):
        score += 2
        reasons.append("Macro qui exécute des commandes ou télécharge")
    return score, reasons


def extra_heuristics(path: Path, head: bytes):
    score, reasons = 0, []
    suf = path.suffix.lower()
    name = path.name.lower()
    if head[:8] == OLE_MAGIC and (b"_VBA_PROJECT" in head or b"V\x00B\x00A\x00" in head):
        s, r = macro_analysis(head)
        score += s
        reasons += r
    if suf in (".docm", ".xlsm", ".pptm", ".dotm", ".xltm"):
        score += 1
        reasons.append("Format Office à macros")
    if suf == ".lnk" and lnk_is_suspicious(head):
        score += 4
        reasons.append("Raccourci qui lance une commande système avec des options d'attaque")
    if name == "autorun.inf" and re.search(rb"(?i)^\s*(open|shellexecute)\s*=", head, re.M):
        score += 4
        reasons.append("autorun.inf qui lance un programme (propagation par clé USB)")
    if suf == ".hta":
        score += 2
        reasons.append("Application HTML (format souvent utilisé par les attaques)")
    return score, reasons


def scan_zip(path, sigs, rules):
    """Analyse le contenu d'une archive ZIP (et des documents Office récents, qui sont des ZIP)."""
    score, reasons = 0, []
    try:
        zf = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError, ValueError):
        return None, 0, []
    with zf:
        entries = [i for i in zf.infolist() if not i.is_dir()]
        small = len(entries) <= 10   # les malwares arrivent dans de petites archives (1 à quelques fichiers)
        for info in zf.infolist()[:500]:
            inner = info.filename
            low = inner.lower()
            if Path(low).suffix in RULE_EXT or "regles/iocs/" in low or "regles\\iocs\\" in low:
                continue  # règles de Malavax dans son propre zip
            if info.flag_bits & 0x1:  # chiffré par mot de passe
                if Path(low).suffix in EXEC_EXT:
                    score += 3
                    reasons.append(f"Archive protégée par mot de passe contenant {Path(inner).name}")
                continue
            if info.file_size > 30 * 1024 * 1024 or info.is_dir():
                continue
            try:
                data = zf.read(info)
            except Exception:
                continue
            if EICAR in data[:256]:
                return ("MALWARE", f"EICAR-Test-File dans l'archive ({inner})"), 0, []
            for h in hashes_of_bytes(data):
                if h in sigs:
                    return ("MALWARE", f"{sigs[h]} dans l'archive ({inner})"), 0, []
            if rules:
                y = yara_check(rules, data=data, name=Path(inner).name)
                if y:
                    return (y[0], f"{y[1]} — dans l'archive ({inner})"), 0, []
            if low.endswith("vbaproject.bin"):
                s, r = macro_analysis(data)
                score += s
                reasons += r
            sfx = [x.lower() for x in Path(low).suffixes]
            if len(sfx) >= 2 and sfx[-1] in EXEC_EXT and sfx[-2] in DOC_EXT:
                score += 4
                reasons.append(f"Double extension dans l'archive ({Path(inner).name})")
            elif small and sfx and sfx[-1] in (".lnk", ".hta", ".vbs", ".js", ".scr", ".ps1", ".wsf", ".jse", ".vbe"):
                score += 4 if len(entries) <= 3 else 2
                reasons.append(f"Script ou raccourci dans l'archive ({Path(inner).name})")
    return None, score, reasons


def scan_file(path: Path, sigs: dict):
    """Retourne (verdict, détail) ou None si le fichier semble sain."""
    if is_own_file(path):
        return None
    try:
        size = path.stat().st_size
        with open(path, "rb") as f:
            head = f.read(MAX_HEURISTIC_READ)
    except (PermissionError, OSError) as e:
        return ("ERREUR", str(e))

    if EICAR in head[:256]:
        return ("MALWARE", "EICAR-Test-File (fichier de test, inoffensif)")
    try:
        for h in hashes_of_file(path):
            if h in sigs:
                return ("MALWARE", f"{sigs[h]} (empreinte {h[:16]}…)")
    except (PermissionError, OSError) as e:
        return ("ERREUR", str(e))

    rules = get_yara()
    yres = yara_check(rules, path=path, name=path.name) if rules and size <= MAX_YARA_SIZE else None
    if yres and yres[0] == "MALWARE":
        return yres

    score, reasons = heuristic_check(path, head)
    s2, r2 = extra_heuristics(path, head)
    score += s2
    reasons += r2
    if head[:2] == b"PK" and size <= MAX_ZIP_SIZE:
        zres, zs, zr = scan_zip(path, sigs, rules)
        if zres and zres[0] == "MALWARE":
            return zres
        if zres:
            yres = yres or zres
        score += zs
        reasons += zr
    if yres:
        return yres
    if score >= HEURISTIC_THRESHOLD:
        return ("SUSPECT", f"score {score} : " + "; ".join(dict.fromkeys(reasons)))
    return None


# ---------------------------------------------------------------- mise à jour en ligne
SB_ZIP_URL = "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip"
MB_URL = "https://bazaar.abuse.ch/export/txt/sha256/recent/"
URLHAUS_HOSTS_URL = "https://urlhaus.abuse.ch/downloads/hostfile/"
VEILLE_URL = "https://raw.githubusercontent.com/labase123/malavax/main/veille/"


def http_get(url, timeout=60, headers=None):
    req = urllib.request.Request(url, headers={"User-Agent": "Malavax/2.3", **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def update_definitions():
    """Télécharge les dernières règles YARA et empreintes. Renvoie une liste de messages."""
    global _c2_cache
    msgs = []
    try:
        data = http_get(SB_ZIP_URL, timeout=240)
        tmp = BASE_DIR / "regles_maj_tmp"
        shutil.rmtree(tmp, ignore_errors=True)
        (tmp / "yara").mkdir(parents=True)
        (tmp / "iocs").mkdir()
        n = 0
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                parts = name.split("/")
                if len(parts) == 3 and parts[1] == "yara" and parts[2].endswith((".yar", ".yara")):
                    (tmp / "yara" / parts[2]).write_bytes(zf.read(name))
                    n += 1
                elif len(parts) == 3 and parts[1] == "iocs" and parts[2] in ("hash-iocs.txt", "c2-iocs.txt"):
                    (tmp / "iocs" / parts[2]).write_bytes(zf.read(name))
                elif len(parts) == 2 and parts[1] in ("LICENSE", "README.md"):
                    (tmp / parts[1]).write_bytes(zf.read(name))
        if n < 50:
            raise RuntimeError("archive incomplète")
        shutil.rmtree(UPD_DIR, ignore_errors=True)
        tmp.rename(UPD_DIR)
        reset_yara()
        _c2_cache = None
        msgs.append(f"Règles YARA signature-base mises à jour ({n} fichiers)")
    except Exception as e:
        msgs.append(f"Règles YARA : échec de la mise à jour ({e})")
    try:
        txt = http_get(MB_URL, timeout=60).decode("utf-8", "ignore")
        hs = re.findall(r"\b[0-9a-fA-F]{64}\b", txt)
        if not hs:
            raise RuntimeError("liste vide")
        MB_FILE.write_text("# MalwareBazaar (abuse.ch) - empreintes récentes\n" + "\n".join(hs),
                           encoding="utf-8")
        msgs.append(f"MalwareBazaar : {len(hs)} empreintes récentes")
    except Exception as e:
        msgs.append(f"MalwareBazaar : indisponible ({e})")
    try:
        msgs.append(update_veille())
    except Exception as e:
        msgs.append(f"Veille Malavax : indisponible ({e})")
    reset_yara()
    get_yara()
    return msgs


def update_veille():
    """Télécharge les règles de veille du projet Malavax (YARA + empreintes).
    Une règle qui ne compile pas est ignorée : on garde alors l'ancienne version."""
    yar = http_get(VEILLE_URL + "malavax-veille.yar", timeout=60)
    hashes = http_get(VEILLE_URL + "malavax-veille-hashes.txt", timeout=60).decode("utf-8", "ignore")
    if len(yar) > 2_000_000 or len(hashes) > 5_000_000:
        raise RuntimeError("fichier trop gros")
    try:
        import yara
        yara.compile(source=yar.decode("utf-8"), externals=YARA_EXT)
    except ImportError:
        pass
    except Exception as e:
        raise RuntimeError(f"règles invalides, ancienne version conservée ({e})")
    VEILLE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = VEILLE_DIR / "maj.tmp"
    tmp.write_bytes(yar)
    tmp.replace(VEILLE_YAR)
    lines = [l for l in hashes.splitlines()
             if l.startswith("#") or re.match(r"^[0-9a-fA-F]{32,64}\b", l.strip())]
    VEILLE_HASH.write_text("\n".join(lines) + "\n", encoding="utf-8")
    n_rules = len(re.findall(rb"^\s*(?:private\s+|global\s+)*rule\s+\w+", yar, re.M))
    n_hash = sum(1 for l in lines if not l.startswith("#"))
    return f"Veille Malavax : {n_rules} règle(s), {n_hash} empreinte(s)"

# ================================================================ OUTILS (moteur)
from concurrent.futures import ThreadPoolExecutor


def run_cmd(args, timeout=60):
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=NOWIN)
        raw = r.stdout
        for enc in ("utf-8", "cp850", "cp1252"):
            try:
                return raw.decode(enc)
            except UnicodeDecodeError:
                continue
        return raw.decode("utf-8", "replace")
    except Exception:
        return ""


def launch_cmd(args):
    """Commande pour relancer Malavax avec des arguments (clic droit, démarrage)."""
    a = " ".join(f'"{x}"' for x in args)
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}" {a}'
    exe = Path(sys.executable)
    pyw = exe.with_name("pythonw.exe")
    return f'"{pyw if pyw.exists() else exe}" "{Path(__file__).resolve()}" {a}'


def ps_quote(s):
    return str(s).replace("'", "''")


# ---------------------------------------------------------------- inspecteur réseau / Wi-Fi
def wifi_info():
    out = run_cmd(["netsh", "wlan", "show", "interfaces"])
    info = {}
    for line in out.splitlines():
        if ":" not in line:
            continue
        k, v = [x.strip() for x in line.split(":", 1)]
        kl = k.lower()
        if kl == "ssid":
            info["ssid"] = v
        elif kl.startswith("authentification") or kl.startswith("authentication"):
            info["auth"] = v
        elif kl.startswith("chiffrement") or kl.startswith("cipher"):
            info["cipher"] = v
    if not info.get("ssid"):
        return None
    a = (info.get("auth", "") + " " + info.get("cipher", "")).lower()
    if "ouvert" in a or "open" in a or "aucun" in a or "none" in a:
        info["verdict"] = ("bad", "Réseau OUVERT : tout le monde peut s'y connecter et espionner")
    elif "wep" in a or "tkip" in a or ("wpa" in a and "wpa2" not in a and "wpa3" not in a):
        info["verdict"] = ("bad", "Sécurité obsolète (WEP/WPA/TKIP) : passez en WPA2 ou WPA3")
    elif "wpa3" in a:
        info["verdict"] = ("ok", "Sécurité WPA3 : excellent")
    else:
        info["verdict"] = ("ok", "Sécurité WPA2 : correct (WPA3 encore mieux si la box le permet)")
    return info


def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 80))  # aucune donnée envoyée
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def default_gateway():
    out = ps("(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | "
             "Select-Object -First 1).NextHop")
    return out or None


def ping_sweep():
    ip = local_ip()
    if not ip or not IS_WIN:
        return
    base = ip.rsplit(".", 1)[0]

    def ping(i):
        subprocess.run(["ping", "-n", "1", "-w", "400", f"{base}.{i}"], capture_output=True,
                       creationflags=NOWIN)
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, range(1, 255)))


def lan_devices():
    """[(ip, mac)] des appareils vus sur le réseau local (table ARP)."""
    out = run_cmd(["arp", "-a"])
    res, seen = [], set()
    for line in out.splitlines():
        m = re.match(r"\s*(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\S+)", line)
        if not m:
            continue
        ip, mac, kind = m.group(1), m.group(2).lower(), m.group(3).lower()
        if not kind.startswith("dyn") or mac.startswith(("ff-ff", "01-00-5e", "33-33")):
            continue
        if ip.endswith(".255") or (ip, mac) in seen:
            continue
        seen.add((ip, mac))
        res.append((ip, mac))
    return res


def mac_is_random(mac):
    return mac[1] in "26ae"


# ---------------------------------------------------------------- webcam / micro
CONSENT = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"


def _filetime(v):
    if not v:
        return None
    try:
        t = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(microseconds=v / 10)
        return t.astimezone()
    except (OverflowError, ValueError):
        return None


def device_usage(kind):
    """kind = 'webcam' ou 'microphone'. Renvoie [(programme, dernière utilisation, en_cours)]."""
    if not IS_WIN:
        return []
    import winreg
    res = []

    def walk(path, packaged):
        try:
            k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, path)
        except OSError:
            return
        with k:
            i = 0
            while True:
                try:
                    sub = winreg.EnumKey(k, i)
                except OSError:
                    break
                i += 1
                if sub == "NonPackaged":
                    continue
                try:
                    with winreg.OpenKey(k, sub) as sk:
                        start = winreg.QueryValueEx(sk, "LastUsedTimeStart")[0]
                        stop = winreg.QueryValueEx(sk, "LastUsedTimeStop")[0]
                except OSError:
                    continue
                name = sub if packaged else sub.replace("#", "\\")
                res.append((name, _filetime(start), bool(start) and stop == 0))
    walk(f"{CONSENT}\\{kind}\\NonPackaged", False)
    walk(f"{CONSENT}\\{kind}", True)
    res.sort(key=lambda r: r[1] or dt.datetime.min.replace(tzinfo=dt.timezone.utc), reverse=True)
    return res


def device_blocked(kind):
    if not IS_WIN:
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, f"{CONSENT}\\{kind}\\NonPackaged") as k:
            return winreg.QueryValueEx(k, "Value")[0] == "Deny"
    except OSError:
        return False


def set_device_blocked(kind, block):
    import winreg
    val = "Deny" if block else "Allow"
    for path in (f"{CONSENT}\\{kind}", f"{CONSENT}\\{kind}\\NonPackaged"):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, path) as k:
            winreg.SetValueEx(k, "Value", 0, winreg.REG_SZ, val)


def pids_for_exe(exe):
    exe = str(exe).lower()
    return [p for p in list_pids() if (proc_path(p) or "").lower() == exe]


# ---------------------------------------------------------------- anti-rançongiciel (fichiers pièges)
CANARY_NAME = "!Malavax-fichier-piege-ne-pas-toucher.docx"
OLD_CANARY_NAMES = ("!" + "Mini" + "AV-fichier-piege-ne-pas-toucher.docx",)


def canary_dirs():
    h = Path.home()
    out = []
    for d in (h / "Documents", h / "Pictures", h / "Images", h / "Desktop", h / "Bureau"):
        try:
            if d.exists() and d.resolve() not in [x.resolve() for x in out]:
                out.append(d)
        except OSError:
            pass
    return out


def ensure_canaries():
    """Crée les fichiers pièges s'ils manquent. Renvoie {chemin: empreinte}."""
    state = {}
    for d in canary_dirs():
        for old in OLD_CANARY_NAMES:
            try:
                (d / old).unlink()
            except OSError:
                pass
        p = d / CANARY_NAME
        try:
            if not p.exists():
                p.write_bytes(b"Malavax - fichier piege anti-rancongiciel. Ne pas modifier.\n" +
                              os.urandom(4096))
                if IS_WIN:
                    ctypes.windll.kernel32.SetFileAttributesW(str(p), 0x2)  # caché
            state[str(p)] = hashlib.sha256(p.read_bytes()).hexdigest()
        except OSError:
            pass
    return state


def cfa_state():
    out = ps("(Get-MpPreference).EnableControlledFolderAccess")
    return {"1": True, "0": False}.get(out)


# ---------------------------------------------------------------- logiciels obsolètes (winget)
def winget_upgrades():
    out = run_cmd(["winget", "upgrade", "--accept-source-agreements"], timeout=180)
    if not out:
        return None
    lines = [l.split("\r")[-1] for l in out.splitlines()]
    idx = next((i for i, l in enumerate(lines) if re.match(r"^-{10,}", l.strip())), None)
    if idx is None or idx == 0:
        return []
    header = lines[idx - 1]
    cols = [m.start() for m in re.finditer(r"\S+", header)]
    if len(cols) < 4:
        return []
    rows = []
    for l in lines[idx + 1:]:
        if not l.strip() or len(l) < cols[3]:
            break
        vals = [l[cols[i]:(cols[i + 1] if i + 1 < len(cols) else None)].strip()
                for i in range(len(cols))]
        if len(vals) >= 4 and vals[1]:
            rows.append(vals[:4])  # nom, id, version, disponible
    return rows


def open_console(title, command):
    if IS_WIN:
        subprocess.Popen(["cmd", "/c", "start", title, "cmd", "/k", command])


# ---------------------------------------------------------------- connexions réseau
SUSPICIOUS_REMOTE_PORTS = {4444: "port par défaut de Metasploit", 4445: "Metasploit",
                           1337: "port « hacker »", 31337: "Back Orifice / port « hacker »",
                           6666: "IRC (botnets)", 6667: "IRC (botnets)", 12345: "NetBus",
                           54321: "porte dérobée", 5555: "ADB / porte dérobée"}


def tcp_connections():
    out = run_cmd(["netstat", "-ano", "-p", "TCP"])
    res = []
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5 and p[0] == "TCP" and p[3].upper() in ("ESTABLISHED", "ÉTABLI", "ETABLI"):
            try:
                rip, rport = p[2].rsplit(":", 1)
                res.append((p[1], rip, int(rport), int(p[4])))
            except ValueError:
                pass
    return res


def connection_alert(rip, rport):
    if rport in SUSPICIOUS_REMOTE_PORTS:
        return f"Port {rport} : {SUSPICIOUS_REMOTE_PORTS[rport]}"
    if rip.lower() in load_c2():
        return "Serveur pirate connu (liste signature-base)"
    return ""


def block_program_internet(exe):
    name = Path(exe).name
    e = ps_quote(exe)
    return run_elevated([
        f"New-NetFirewallRule -DisplayName 'Malavax - blocage {ps_quote(name)} (sortant)' "
        f"-Direction Outbound -Program '{e}' -Action Block | Out-Null",
        f"New-NetFirewallRule -DisplayName 'Malavax - blocage {ps_quote(name)} (entrant)' "
        f"-Direction Inbound -Program '{e}' -Action Block | Out-Null"])


# ---------------------------------------------------------------- mots de passe (Have I Been Pwned)
def pwned_count(password):
    """Méthode k-anonymat : seuls les 5 premiers caractères de l'empreinte SHA-1 sont envoyés."""
    # SHA-1 est imposé par l'API Pwned Passwords (k-anonymat) : le mot de passe n'est ni stocké
    # ni protégé par cette empreinte, seuls ses 5 premiers caractères partent sur Internet.
    h = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()  # lgtm[py/weak-sensitive-data-hashing]
    data = http_get(f"https://api.pwnedpasswords.com/range/{h[:5]}", timeout=20,
                    headers={"Add-Padding": "true"}).decode()
    for line in data.splitlines():
        suf, _, cnt = line.partition(":")
        if suf.strip() == h[5:]:
            return int(cnt)
    return 0


def password_strength(pw):
    classes = sum(bool(re.search(p, pw)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
    if len(pw) >= 14 and classes >= 3:
        return "ok", "Robuste"
    if len(pw) >= 10 and classes >= 2:
        return "warn", "Moyen : visez 14 caractères ou plus"
    return "bad", "Faible : trop court ou trop simple"


# ---------------------------------------------------------------- destructeur de fichiers
def shred_file(path: Path, passes=3):
    size = path.stat().st_size
    with open(path, "r+b") as f:
        for _ in range(passes):
            f.seek(0)
            left = size
            while left:
                n = min(CHUNK, left)
                f.write(os.urandom(n))
                left -= n
            f.flush()
            os.fsync(f.fileno())
    tmp = path.with_name(uuid.uuid4().hex)
    path.rename(tmp)
    tmp.unlink()


# ---------------------------------------------------------------- protection Web (fichier hosts)
HOSTS = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
MARK_START, MARK_END = "# >>> Malavax blocage sites malveillants", "# <<< Malavax blocage sites malveillants"
OLD_MARKS = ("# >>> " + "Mini" + "AV blocage sites malveillants", "# <<< " + "Mini" + "AV blocage sites malveillants")
PROTECTED_DOMAINS = ["google.", "microsoft.", "windowsupdate", "live.com", "bing.com", "apple.com",
                     "facebook.com", "paypal.", "amazon.", "mcafee", "avast", "avg.com",
                     "bitdefender", "kaspersky", "eset.", "malwarebytes", "norton", "virustotal",
                     "sophos", "trendmicro", "credit-agricole", "bnpparibas", "societegenerale",
                     "labanquepostale", "caisse-epargne", "boursorama", "lcl.fr", "creditmutuel",
                     "ameli.fr", "impots.gouv", "abuse.ch", "github.com"]


def _hosts_text():
    try:
        return HOSTS.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _strip_block(text):
    for a, b in ((MARK_START, MARK_END), OLD_MARKS):
        text = re.sub(re.escape(a) + r".*?" + re.escape(b) + r"\n?", "", text, flags=re.S)
    return text


def hosts_suspicious():
    res = []
    for line in _strip_block(_hosts_text()).splitlines():
        s = line.split("#")[0].split()
        if len(s) < 2:
            continue
        for name in s[1:]:
            if any(k in name.lower() for k in PROTECTED_DOMAINS):
                res.append((line.strip(), name))
                break
    return res


def hosts_block_count():
    m = re.search(re.escape(MARK_START) + r"(.*?)" + re.escape(MARK_END), _hosts_text(), re.S)
    return len([l for l in m.group(1).splitlines() if l.strip()]) if m else 0


def _write_hosts(text):
    tmp = BASE_DIR / "hosts.nouveau"
    tmp.write_text(text, encoding="utf-8")
    return run_elevated([f"Copy-Item -LiteralPath '{ps_quote(tmp)}' -Destination '{ps_quote(HOSTS)}' -Force",
                         "ipconfig /flushdns | Out-Null"])


def hosts_repair():
    bad = {l for l, _ in hosts_suspicious()}
    text = "\n".join(l for l in _hosts_text().splitlines() if l.strip() not in bad) + "\n"
    return _write_hosts(text)


def hosts_set_blocking(enable):
    base = _strip_block(_hosts_text()).rstrip("\n") + "\n"
    if not enable:
        return _write_hosts(base), 0
    domains = set()
    try:
        txt = http_get(URLHAUS_HOSTS_URL, timeout=90).decode("utf-8", "ignore")
        for line in txt.splitlines():
            p = line.split("#")[0].split()
            if len(p) >= 2:
                domains.add(p[1].lower())
    except Exception:
        pass
    for x in load_c2():
        if re.search(r"[a-z]", x) and "." in x and "/" not in x:
            domains.add(x)
    domains = sorted(d for d in domains if not any(k in d for k in PROTECTED_DOMAINS))
    if not domains:
        raise RuntimeError("impossible de télécharger la liste des sites malveillants")
    block = MARK_START + "\n" + "\n".join(f"0.0.0.0 {d}" for d in domains) + "\n" + MARK_END + "\n"
    return _write_hosts(base + block), len(domains)


# ---------------------------------------------------------------- clés USB
def removable_drives():
    if not IS_WIN:
        return set()
    k = ctypes.windll.kernel32
    mask = k.GetLogicalDrives()
    out = set()
    for i in range(26):
        if mask >> i & 1:
            d = f"{chr(65 + i)}:\\"
            if k.GetDriveTypeW(d) == 2:  # DRIVE_REMOVABLE
                out.add(d)
    return out


# ---------------------------------------------------------------- désinstallation
def _safe_to_delete_app_dir(d):
    """Vrai seulement pour un vrai dossier Malavax (jamais le Bureau, Téléchargements, un disque…)."""
    try:
        d = d.resolve()
        h = Path.home().resolve()
        if not ((d / "Malavax.pyw").is_file() or (d / "Malavax.exe").is_file()) or not (d / "regles").is_dir():
            return False
        if d == Path(d.anchor) or d == h or d in [(h / x).resolve() for x in
                ("Desktop", "Bureau", "Downloads", "Téléchargements", "Documents", "OneDrive")]:
            return False
        if any((x / ".git").exists() for x in [d, *d.parents]):
            return False        # copie de développement (dépôt git) : on n'efface rien
        n = 0
        for _root, _dirs, files in os.walk(d):
            n += len(files)
            if n > 3000:
                return False
        return True
    except OSError:
        return False


def uninstall_malavax(remove_data):
    """Annule ce que Malavax a ajouté à Windows. Renvoie (fait, dossier_app_supprimable).
    Les réglages de sécurité corrigés (SMBv1, Bureau à distance…) et l'accès contrôlé
    aux dossiers de Defender sont volontairement conservés : ils protègent le PC."""
    done = []
    for d in canary_dirs():
        for name in (CANARY_NAME, *OLD_CANARY_NAMES):
            try:
                (d / name).unlink()
                done.append(f"Fichier piège supprimé : {d / name}")
            except OSError:
                pass
    if IS_WIN:
        for label, fn in (("Lancement au démarrage retiré", lambda: set_autostart(False)),
                          ("« Analyser avec Malavax » retiré du clic droit", lambda: set_context_menu(False))):
            try:
                fn()
                done.append(label)
            except OSError:
                pass
        for kind, lab in (("webcam", "Webcam"), ("microphone", "Micro")):
            try:
                if device_blocked(kind):
                    set_device_blocked(kind, False)
                    done.append(f"{lab} de nouveau autorisé(e)")
            except OSError:
                pass
        cmds = []
        if hosts_block_count():
            tmp = BASE_DIR / "hosts.nouveau"
            try:
                tmp.write_text(_strip_block(_hosts_text()).rstrip("\n") + "\n", encoding="utf-8")
                cmds += [f"Copy-Item -LiteralPath '{ps_quote(tmp)}' -Destination '{ps_quote(HOSTS)}' -Force",
                         "ipconfig /flushdns | Out-Null"]
                done.append("Blocage des sites malveillants retiré du fichier hosts")
            except OSError:
                pass
        if (ps("(Get-NetFirewallRule -DisplayName 'Malavax - blocage*' -ErrorAction SilentlyContinue).Count")
                or "0").strip() not in ("", "0"):
            cmds.append("Get-NetFirewallRule -DisplayName 'Malavax - blocage*' | Remove-NetFirewallRule")
            done.append("Programmes bloqués par Malavax de nouveau autorisés sur Internet")
        if cmds and not run_elevated(cmds):
            done.append("Attention : la partie administrateur (fichier hosts, pare-feu) n'a pas pu être faite")
    return done, _safe_to_delete_app_dir(APP_DIR)


def schedule_self_delete(app_dir, data_dir):
    """Efface le dossier de Malavax (et ses données) quelques secondes après sa fermeture."""
    targets = []
    if app_dir:
        targets.append(app_dir)
    if data_dir and data_dir.name.lower() in (".malavax", ".miniav"):
        targets.append(data_dir)
    if not targets or not IS_WIN:
        return False
    cmd = "ping -n 5 127.0.0.1 >nul" + "".join(f' & rmdir /s /q "{t}"' for t in targets)
    try:
        subprocess.Popen(["cmd", "/c", cmd], cwd=str(Path(targets[0]).parent),
                         creationflags=0x00000008 | 0x00000200)  # DETACHED_PROCESS, nouveau groupe
        return True
    except OSError:
        return False


# ---------------------------------------------------------------- menu clic droit
def set_context_menu(on):
    import winreg
    for old in (r"Software\Classes\*\shell\Mini" + "AV", r"Software\Classes\Directory\shell\Mini" + "AV"):
        for sub in (old + r"\command", old):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except OSError:
                pass
    for base in (r"Software\Classes\*\shell\Malavax", r"Software\Classes\Directory\shell\Malavax"):
        if on:
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Analyser avec Malavax")
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, base + r"\command") as c:
                winreg.SetValueEx(c, "", 0, winreg.REG_SZ, launch_cmd(["--scan", "%1"]))
        else:
            for sub in (base + r"\command", base):
                try:
                    winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
                except OSError:
                    pass


# ---------------------------------------------------------------- une seule instance
INSTANCE_PORT = 47653


def single_instance():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", INSTANCE_PORT))
        s.listen(2)
        return s
    except OSError:
        s.close()
        try:
            c = socket.create_connection(("127.0.0.1", INSTANCE_PORT), 2)
            c.sendall(b"show")
            c.close()
        except OSError:
            pass
        return None

# ================================================================ GARDIEN ÉTENDU
USER_WRITABLE = ("\\appdata\\", "\\temp\\", "\\downloads\\", "\\téléchargements\\",
                 "\\desktop\\", "\\bureau\\", "\\users\\public\\")


class GuardianPlus(Guardian):
    def __init__(self, events, settings):
        super().__init__(events)
        self.settings = settings
        self.recent = []            # (heure, pid, exe) des programmes lancés récemment
        self.canaries = {}
        self.cam_alerted = set()
        self.conn_alerted = set()
        self.drives = set()
        self.busy_scan = threading.Lock()

    # -- processus : on garde aussi l'historique pour l'anti-rançongiciel
    def check_processes(self, first=False):
        pids = list_pids()
        now = time.time()
        for pid in pids - self.seen_pids:
            if not first:
                exe = proc_path(pid)
                if exe:
                    self.recent.append((now, pid, exe))
        self.recent = [r for r in self.recent if now - r[0] < 900]
        super().check_processes(first)

    # -- fichiers pièges
    def check_canaries(self):
        if not self.settings.get("canaries", True):
            return
        for path, h in list(self.canaries.items()):
            p = Path(path)
            try:
                cur = hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else None
            except OSError:
                cur = "?"
            if cur == h:
                continue
            killed = []
            me = {os.getpid()}
            for t, pid, exe in reversed(self.recent):
                low = exe.lower()
                if pid in me or "\\appdata\\local\\microsoft\\" in low or low == sys.executable.lower():
                    continue
                if any(k in low for k in USER_WRITABLE) and kill_pid(pid):
                    killed.append(exe)
            detail = (f"Le fichier piège {p.name} a été modifié ou supprimé dans {p.parent}. "
                      + (f"Programmes arrêtés : {', '.join(Path(k).name for k in killed)}."
                         if killed else "Aucun programme suspect récent trouvé."))
            self.emit("danger", "ALERTE RANÇONGICIEL", detail,
                      ("quarantine_many", killed) if killed else None)
            self.canaries = ensure_canaries()
            break

    # -- webcam et micro
    def check_devices_av(self):
        allowed = set(self.settings.get("cam_allowed", []))
        for kind, label in (("webcam", "webcam"), ("microphone", "micro")):
            for name, _when, in_use in device_usage(kind):
                key = (kind, name)
                if in_use and name not in allowed and key not in self.cam_alerted:
                    self.cam_alerted.add(key)
                    self.emit("warn", f"Votre {label} est utilisé(e)", Path(name).name if "\\" in name else name,
                              ("cam_block", kind, name))
                elif not in_use:
                    self.cam_alerted.discard(key)

    # -- connexions sortantes suspectes (session Metasploit, serveurs pirates…)
    def check_connections(self):
        for _l, rip, rport, pid in tcp_connections():
            why = connection_alert(rip, rport)
            key = (pid, rip, rport)
            if why and key not in self.conn_alerted:
                self.conn_alerted.add(key)
                exe = proc_path(pid) or f"PID {pid}"
                self.emit("danger", "Connexion suspecte", f"{Path(exe).name} → {rip}:{rport} — {why}",
                          ("kill", pid, exe if exe.startswith(("C:", "D:", "\\")) else "", "port"))

    # -- nouveaux appareils sur le réseau
    def check_lan(self):
        known = set(self.settings.get("known_devices", []))
        cur = lan_devices()
        if not known and cur:
            self.settings["known_devices"] = sorted({m for _, m in cur})
            save_settings(self.settings)
            return
        for ip, mac in cur:
            if mac not in known:
                known.add(mac)
                self.settings.setdefault("pending_devices", [])
                self.emit("warn", "Nouvel appareil sur votre réseau",
                          f"{ip} ({mac}){' — adresse MAC aléatoire, sûrement un téléphone' if mac_is_random(mac) else ''}",
                          ("device_known", mac))
                self.settings["known_devices"] = sorted(known)
                save_settings(self.settings)

    # -- clés USB
    def check_usb(self):
        cur = removable_drives()
        for d in cur - self.drives:
            if self.settings.get("usb_scan", True):
                self.emit("info", "Clé USB détectée", f"Analyse automatique de {d}…")
                threading.Thread(target=self.scan_tree, args=([Path(d)], f"Clé USB {d}"),
                                 daemon=True).start()
        self.drives = cur

    # -- analyse planifiée et mises à jour automatiques
    def check_schedule(self):
        now = dt.datetime.now()
        hhmm = self.settings.get("daily_scan", "12:30")
        today = now.strftime("%Y-%m-%d")
        if hhmm and self.settings.get("last_daily") != today and now.strftime("%H:%M") >= hhmm:
            self.settings["last_daily"] = today
            save_settings(self.settings)
            threading.Thread(target=self.scan_tree, args=(quick_scan_targets(), "Analyse planifiée"),
                             daemon=True).start()
        last = self.settings.get("last_update", "")
        if self.settings.get("auto_update", True) and last[:10] != today and now.hour >= 9:
            self.settings["last_update"] = now.isoformat(timespec="minutes")
            save_settings(self.settings)

            def upd():
                msgs = update_definitions()
                self.sigs = load_signatures()
                self.emit("info", "Mise à jour automatique", " · ".join(msgs))
            threading.Thread(target=upd, daemon=True).start()

    def scan_tree(self, roots, label):
        with self.busy_scan:
            sigs = load_signatures()
            n = found = 0
            for root in roots:
                for f in iter_files(root):
                    n += 1
                    res = scan_file(f, sigs)
                    if not res or res[0] == "ERREUR":
                        continue
                    found += 1
                    if res[0] == "MALWARE":
                        try:
                            quarantine(f, res[1])
                            self.emit("danger", "Menace bloquée", f"{f.name} — {res[1]}")
                        except OSError:
                            self.emit("danger", "Menace détectée", f"{f} — {res[1]}")
                    else:
                        self.emit("warn", "Fichier suspect", f"{f.name} — {res[1]}",
                                  ("quarantine", str(f), res[1]))
            self.emit("ok" if not found else "warn", f"{label} terminée",
                      f"{n} fichiers analysés, {found} problème(s) trouvé(s).")

    def run(self):
        self.sigs = load_signatures()
        get_yara()
        self.file_state = self._snapshot()
        self.check_processes(first=True)
        self.check_autostart(first=True)
        self.check_ports(first=True)
        self.canaries = ensure_canaries() if self.settings.get("canaries", True) else {}
        self.drives = removable_drives()
        self.events.put(("rt_ready",))
        while True:
            if not self.running.wait(1):
                continue
            self.ticks += 1
            for every, fn in ((1, self.check_processes), (2, self.check_files), (2, self.check_canaries),
                              (3, self.check_devices_av), (3, self.check_usb), (4, self.check_connections),
                              (5, self.check_autostart), (10, self.check_ports), (60, self.check_lan),
                              (30, self.check_schedule)):
                if self.ticks % every == 0:
                    try:
                        fn()
                    except Exception as e:
                        self.events.put(("rt_error", f"{fn.__name__} : {e}"))
            if self.ticks % 300 == 0:
                self.sigs = load_signatures()
            time.sleep(0.5)


class FlatButton(tk.Canvas):
    """Bouton arrondi avec effet de survol."""

    def __init__(self, master, text, command, bg=ACCENT, hover=ACCENT_DARK, fg="#0b1a14",
                 width=200, height=44, font_size=11, parent_bg=BG):
        super().__init__(master, width=width, height=height, bg=parent_bg,
                         highlightthickness=0, cursor="hand2")
        self.cmd, self.c_bg, self.c_hover, self.fg = command, bg, hover, fg
        self.w, self.h, self.text, self.fs = width, height, text, font_size
        self.enabled = True
        self._draw(bg)
        self.bind("<Enter>", lambda e: self.enabled and self._draw(self.c_hover))
        self.bind("<Leave>", lambda e: self.enabled and self._draw(self.c_bg))
        self.bind("<Button-1>", lambda e: self.enabled and self.cmd())

    def _draw(self, color):
        self.delete("all")
        r, w, h = self.h // 2, self.w, self.h
        self.create_oval(0, 0, h, h, fill=color, outline=color)
        self.create_oval(w - h, 0, w, h, fill=color, outline=color)
        self.create_rectangle(r, 0, w - r, h, fill=color, outline=color)
        self.create_text(w / 2, h / 2, text=self.text, fill=self.fg,
                         font=(FONT, self.fs, "bold"))

    def set_enabled(self, on):
        self.enabled = on
        self._draw(self.c_bg if on else "#3a4560")
        self.config(cursor="hand2" if on else "arrow")


class Toast(tk.Toplevel):
    """Petite notification en bas à droite de l'écran."""
    stack = []

    def __init__(self, master, level, title, detail, action_label=None, action=None, ttl=8000):
        super().__init__(master)
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        color = {"danger": DANGER, "warn": WARN}.get(level, ACCENT)
        self.configure(bg=color)
        inner = tk.Frame(self, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=(5, 0))
        top = tk.Frame(inner, bg=PANEL)
        top.pack(fill="x", padx=14, pady=(10, 0))
        tk.Label(top, text="Malavax · " + title, bg=PANEL, fg=TEXT,
                 font=(FONT, 10, "bold")).pack(side="left")
        x = tk.Label(top, text="✕", bg=PANEL, fg=MUTED, cursor="hand2", font=(FONT, 10))
        x.pack(side="right")
        x.bind("<Button-1>", lambda e: self.close())
        tk.Label(inner, text=detail, bg=PANEL, fg=MUTED, font=(FONT, 9), wraplength=330,
                 justify="left", anchor="w").pack(fill="x", padx=14, pady=(4, 10))
        if action:
            def do():
                action()
                self.close()
            FlatButton(inner, action_label, do, bg=color, hover=color, fg="#111",
                       width=200, height=30, font_size=9, parent_bg=PANEL).pack(anchor="w", padx=14,
                                                                                pady=(0, 12))
        self.update_idletasks()
        w, h = 380, self.winfo_reqheight()
        Toast.stack = [t for t in Toast.stack if t.winfo_exists()]
        offset = sum(t.winfo_reqheight() + 10 for t in Toast.stack)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        self.geometry(f"{w}x{h}+{sw - w - 20}+{sh - h - 70 - offset}")
        Toast.stack.append(self)
        self.after(ttl if not action else ttl * 2, self.close)

    def close(self):
        if self.winfo_exists():
            self.destroy()


class MalavaxApp(tk.Tk):
    def __init__(self, scan_only=None):
        super().__init__()
        self.scan_only = scan_only
        ensure_dirs()
        self.title("Malavax")
        try:
            self._icon = tk.PhotoImage(file=str(APP_DIR / "assets" / "malavax.png"))
            self.iconphoto(True, self._icon)
        except Exception:
            pass
        self.geometry("1100x700")
        self.minsize(900, 600)
        self.configure(bg=BG)
        self.q = queue.Queue()
        self.stop_flag = threading.Event()
        self.scanning = False
        self.findings = []
        self.pulse = 0

        self.settings = load_settings()
        self.told_minimized = False
        self._style()
        self._layout()
        self.show_page("home")
        self.guardian = GuardianPlus(self.q, self.settings)
        if scan_only:
            self.after(300, lambda: self._start([Path(scan_only)], "Analyse de " + Path(scan_only).name))
        else:
            if self.settings["realtime"]:
                self.guardian.running.set()
            self.guardian.start()
        self._update_rt_ui()
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(80, self._poll)
        self.after(60, self._animate)

    # ---------------------------------------------------------- style
    def _style(self):
        st = ttk.Style(self)
        st.theme_use("clam")
        st.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=TEXT,
                     rowheight=30, borderwidth=0, font=(FONT, 10))
        st.configure("Treeview.Heading", background=PANEL, foreground=MUTED,
                     font=(FONT, 10, "bold"), borderwidth=0, relief="flat")
        st.map("Treeview", background=[("selected", "#2d3b5e")])
        st.map("Treeview.Heading", background=[("active", PANEL)])
        st.configure("AV.Horizontal.TProgressbar", troughcolor=CARD, background=ACCENT,
                     bordercolor=CARD, lightcolor=ACCENT, darkcolor=ACCENT, thickness=8)

    # ---------------------------------------------------------- structure
    def _layout(self):
        side = tk.Frame(self, bg=PANEL, width=210)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)

        logo = tk.Canvas(side, width=210, height=90, bg=PANEL, highlightthickness=0)
        logo.pack(pady=(18, 10))
        self._cube(logo, 44, 46, 0.42)
        logo.create_text(80, 36, text="Malavax", anchor="w", fill=TEXT, font=(FONT, 17, "bold"))
        logo.create_text(81, 58, text="ANTIVIRUS", anchor="w", fill=CUBE_BLUE, font=(FONT, 8, "bold"))

        self.nav = {}
        for key, label in [("home", "Accueil"), ("protect", "Temps réel"), ("results", "Résultats"),
                           ("shield", "Blindage réseau"), ("quarantine", "Quarantaine"),
                           ("tools", "Outils"), ("settings", "Réglages")]:
            b = tk.Label(side, text="   " + label, anchor="w", bg=PANEL, fg=MUTED,
                         font=(FONT, 11), padx=14, pady=12, cursor="hand2")
            b.pack(fill="x", padx=12, pady=2)
            b.bind("<Button-1>", lambda e, k=key: self.show_page(k))
            self.nav[key] = b

        tk.Label(side, text="Complète Windows Defender,\nne le remplace pas.",
                 bg=PANEL, fg="#5d6780", font=(FONT, 8), justify="left").pack(side="bottom", pady=16)

        self.main = tk.Frame(self, bg=BG)
        self.main.pack(side="left", fill="both", expand=True)
        self.pages = {"home": self._page_home(), "results": self._page_results(),
                      "quarantine": self._page_quarantine(), "settings": self._page_settings(),
                      "shield": self._page_shield(), "protect": self._page_protect(),
                      "tools": self._page_tools()}
        for key, *_ in self.TOOLS:
            self.pages[key] = getattr(self, "_page_" + key)()

    def show_page(self, key):
        for k, p in self.pages.items():
            p.pack_forget()
        for b in self.nav.values():
            b.config(bg=PANEL, fg=MUTED)
        self.pages[key].pack(fill="both", expand=True, padx=36, pady=28)
        self.nav[key if key in self.nav else "tools"].config(bg=CARD, fg=TEXT)
        loader = {"tool_net": self.load_net, "tool_cam": self.load_cam, "tool_ransom": self.load_ransom,
                  "tool_startup": self.load_startup, "tool_conns": self.load_conns,
                  "tool_web": self.load_web}.get(key)
        if loader:
            loader()
        if key == "quarantine":
            self._refresh_quarantine()
        if key == "settings":
            self._refresh_sigcount()

    # ---------------------------------------------------------- dessin
    def _shield(self, cv, cx, cy, s, color, tag=None, check=True):
        pts = [cx, cy - s * 1.15, cx + s, cy - s * 0.7, cx + s * 0.9, cy + s * 0.25,
               cx, cy + s * 1.15, cx - s * 0.9, cy + s * 0.25, cx - s, cy - s * 0.7]
        cv.create_polygon(pts, fill=color, outline=color, smooth=True, tags=tag)
        if check:
            cv.create_line(cx - s * .4, cy, cx - s * .08, cy + s * .35, cx + s * .45, cy - s * .35,
                           fill=BG, width=max(3, int(s / 6)), capstyle="round",
                           joinstyle="round", tags=tag)

    def _cube(self, cv, cx, cy, k):
        """Le logo Malavax : un cube (machine virtuelle) portant un bouclier."""
        def pts(*xy):
            return [v for i, v in enumerate(xy)
                    for v in [cx + (v - 60) * k if i % 2 == 0 else cy + (v - 66) * k]]
        cv.create_polygon(pts(60, 10, 108, 38, 60, 66, 12, 38), fill="#9fdcff", outline="")
        cv.create_polygon(pts(12, 38, 60, 66, 60, 122, 12, 94), fill=CUBE_BLUE, outline="")
        cv.create_polygon(pts(60, 66, 108, 38, 108, 94, 60, 122), fill="#1f6fa6", outline="")
        cv.create_line(pts(70, 84, 76, 88, 89, 72), fill="white", width=max(1, int(3 * k * 2)),
                       capstyle="round", joinstyle="round")

    def _draw_status(self):
        cv = self.status_cv
        cv.delete("all")
        cx, cy = 140, 130
        if self.scanning:
            color, title = ACCENT, "Analyse en cours…"
        elif any(f[0] == "MALWARE" for f in self.findings):
            color, title = DANGER, "Menaces détectées"
        elif self.findings:
            color, title = WARN, "Fichiers suspects"
        else:
            color, title = ACCENT, "Votre PC semble sain"
        glow = 18 + (6 * abs((self.pulse % 40) - 20) / 20 if self.scanning else 0)
        for i in range(4, 0, -1):
            r = 70 + glow * i / 4
            cv.create_oval(cx - r, cy - r, cx + r, cy + r, outline=color,
                           width=1, stipple="gray50" if i > 1 else "")
        if self.scanning:
            a = (self.pulse * 9) % 360
            cv.create_arc(cx - 92, cy - 92, cx + 92, cy + 92, start=a, extent=80,
                          style="arc", outline=color, width=4)
        self._shield(cv, cx, cy, 50, color, check=not self.scanning)
        self.status_title.config(text=title, fg=TEXT)

    def _animate(self):
        self.pulse += 1
        if self.pages["home"].winfo_ismapped():
            self._draw_status()
        self.after(50 if self.scanning else 400, self._animate)

    # ---------------------------------------------------------- page Accueil
    def _page_home(self):
        p = tk.Frame(self.main, bg=BG)
        top = tk.Frame(p, bg=BG)
        top.pack(fill="x")
        self.status_cv = tk.Canvas(top, width=280, height=260, bg=BG, highlightthickness=0)
        self.status_cv.pack(side="left")

        info = tk.Frame(top, bg=BG)
        info.pack(side="left", fill="both", expand=True, padx=(10, 0))
        self.status_title = tk.Label(info, text="", bg=BG, fg=TEXT, font=(FONT, 22, "bold"))
        self.status_title.pack(anchor="w", pady=(48, 4))
        self.rt_pill = tk.Label(info, text="", bg=BG, font=(FONT, 10, "bold"), cursor="hand2")
        self.rt_pill.pack(anchor="w", pady=(0, 6))
        self.rt_pill.bind("<Button-1>", lambda e: self.show_page("protect"))
        self.status_sub = tk.Label(info, text="Cliquez sur « Analyser maintenant » pour vérifier votre PC.",
                                   bg=BG, fg=MUTED, font=(FONT, 11), wraplength=440, justify="left")
        self.status_sub.pack(anchor="w")

        self.big_btn = FlatButton(info, "ANALYSER MAINTENANT", self.start_quick,
                                  width=280, height=56, font_size=13)
        self.big_btn.pack(anchor="w", pady=(22, 0))

        # Progression
        self.prog_frame = tk.Frame(p, bg=BG)
        self.prog = ttk.Progressbar(self.prog_frame, style="AV.Horizontal.TProgressbar",
                                    mode="indeterminate")
        self.prog.pack(fill="x")
        row = tk.Frame(self.prog_frame, bg=BG)
        row.pack(fill="x", pady=(8, 0))
        self.prog_count = tk.Label(row, text="", bg=BG, fg=TEXT, font=(FONT, 10, "bold"))
        self.prog_count.pack(side="left")
        self.stop_btn = FlatButton(row, "Arrêter", self.stop_scan, bg=CARD, hover="#2a3552",
                                   fg=TEXT, width=110, height=32, font_size=10)
        self.stop_btn.pack(side="right")
        self.prog_file = tk.Label(self.prog_frame, text="", bg=BG, fg=MUTED, font=(FONT, 9),
                                  anchor="w")
        self.prog_file.pack(fill="x", pady=(4, 0))

        # Cartes d'options
        self.cards = tk.Frame(p, bg=BG)
        self.cards.pack(fill="x", pady=(26, 0))
        opts = [("Analyse rapide", "Téléchargements, Bureau,\ndossiers temporaires, démarrage",
                 self.start_quick),
                ("Analyse complète", "Tout votre dossier utilisateur\n(plus long)", self.start_full),
                ("Dossier au choix", "Choisissez un dossier\nou une clé USB", self.start_custom),
                ("Blindage réseau", "Bloquer les attaques\nvenues du réseau (Kali…)",
                 lambda: (self.show_page("shield"), self.run_audit()))]
        for i, (t, d, cmd) in enumerate(opts):
            c = tk.Frame(self.cards, bg=CARD, cursor="hand2")
            c.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0 if i % 2 == 0 else 8, 0),
                   pady=(0 if i < 2 else 8, 0))
            self.cards.columnconfigure(i % 2, weight=1)
            l1 = tk.Label(c, text=t, bg=CARD, fg=TEXT, font=(FONT, 12, "bold"), anchor="w")
            l1.pack(fill="x", padx=18, pady=(16, 2))
            l2 = tk.Label(c, text=d, bg=CARD, fg=MUTED, font=(FONT, 9), anchor="w", justify="left")
            l2.pack(fill="x", padx=18, pady=(0, 16))
            for w in (c, l1, l2):
                w.bind("<Button-1>", lambda e, f=cmd: f())
                w.bind("<Enter>", lambda e, cc=c: self._hover_card(cc, True))
                w.bind("<Leave>", lambda e, cc=c: self._hover_card(cc, False))
        return p

    def _hover_card(self, card, on):
        col = "#283353" if on else CARD
        card.config(bg=col)
        for ch in card.winfo_children():
            ch.config(bg=col)

    # ---------------------------------------------------------- page Résultats
    def _page_results(self):
        p = tk.Frame(self.main, bg=BG)
        tk.Label(p, text="Résultats de l'analyse", bg=BG, fg=TEXT,
                 font=(FONT, 20, "bold")).pack(anchor="w")
        self.res_summary = tk.Label(p, text="Aucune analyse pour l'instant.", bg=BG, fg=MUTED,
                                    font=(FONT, 11), wraplength=780, justify="left")
        self.res_summary.pack(anchor="w", pady=(4, 14))
        self.res_tree = self._tree(p, [("verdict", "Type", 100), ("file", "Fichier", 380),
                                       ("detail", "Pourquoi", 380)])
        self.res_tree.tag_configure("MALWARE", foreground=DANGER)
        self.res_tree.tag_configure("SUSPECT", foreground=WARN)
        btns = tk.Frame(p, bg=BG)
        btns.pack(fill="x", pady=(14, 0))
        FlatButton(btns, "Tout mettre en quarantaine", self.quarantine_all,
                   width=250).pack(side="left")
        FlatButton(btns, "Sélection en quarantaine", self.quarantine_selected, bg=CARD,
                   hover="#2a3552", fg=TEXT, width=220).pack(side="left", padx=10)
        FlatButton(btns, "Ignorer la sélection", self.ignore_selected, bg=CARD,
                   hover="#2a3552", fg=TEXT, width=190).pack(side="left")
        return p

    def _tree(self, parent, cols):
        fr = tk.Frame(parent, bg=CARD)
        fr.pack(fill="both", expand=True)
        tree = ttk.Treeview(fr, columns=[c[0] for c in cols], show="headings",
                            selectmode="extended")
        for key, label, w in cols:
            tree.heading(key, text=label, anchor="w")
            tree.column(key, width=w, anchor="w")
        sb = ttk.Scrollbar(fr, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side="left", fill="both", expand=True, padx=2, pady=2)
        sb.pack(side="right", fill="y")
        return tree

    # ---------------------------------------------------------- page Quarantaine
    def _page_quarantine(self):
        p = tk.Frame(self.main, bg=BG)
        tk.Label(p, text="Quarantaine", bg=BG, fg=TEXT, font=(FONT, 20, "bold")).pack(anchor="w")
        tk.Label(p, text="Les fichiers isolés sont neutralisés et ne peuvent plus s'exécuter.",
                 bg=BG, fg=MUTED, font=(FONT, 11)).pack(anchor="w", pady=(4, 14))
        self.q_tree = self._tree(p, [("id", "ID", 100), ("date", "Date", 160),
                                     ("file", "Emplacement d'origine", 360),
                                     ("reason", "Raison", 260)])
        btns = tk.Frame(p, bg=BG)
        btns.pack(fill="x", pady=(14, 0))
        FlatButton(btns, "Tout sélectionner", lambda: self.q_tree.selection_set(self.q_tree.get_children()),
                   bg=CARD, hover="#2a3552", fg=TEXT, width=170).pack(side="left", padx=(0, 10))
        FlatButton(btns, "Restaurer", self.restore_selected, bg=CARD, hover="#2a3552",
                   fg=TEXT, width=150).pack(side="left")
        FlatButton(btns, "Supprimer définitivement", self.delete_selected, bg=DANGER,
                   hover="#d04545", fg="white", width=240).pack(side="left", padx=10)
        return p


    # ---------------------------------------------------------- page Temps réel
    def _page_protect(self):
        p = tk.Frame(self.main, bg=BG)
        tk.Label(p, text="Protection en temps réel", bg=BG, fg=TEXT,
                 font=(FONT, 20, "bold")).pack(anchor="w")
        tk.Label(p, text="Malavax surveille votre PC en continu et réagit en une à deux secondes.",
                 bg=BG, fg=MUTED, font=(FONT, 10)).pack(anchor="w", pady=(4, 14))

        card = tk.Frame(p, bg=CARD)
        card.pack(fill="x")
        left = tk.Frame(card, bg=CARD)
        left.pack(side="left", fill="x", expand=True, padx=20, pady=16)
        self.rt_title = tk.Label(left, text="", bg=CARD, fg=TEXT, font=(FONT, 15, "bold"))
        self.rt_title.pack(anchor="w")
        self.rt_sub = tk.Label(left, text="", bg=CARD, fg=MUTED, font=(FONT, 9))
        self.rt_sub.pack(anchor="w")
        self.rt_toggle = tk.Canvas(card, width=74, height=38, bg=CARD, highlightthickness=0,
                                   cursor="hand2")
        self.rt_toggle.pack(side="right", padx=20)
        self.rt_toggle.bind("<Button-1>", lambda e: self.toggle_realtime())

        grid = tk.Frame(p, bg=BG)
        grid.pack(fill="x", pady=(10, 0))
        self.rt_items = []
        items = [("Fichiers", "Chaque nouveau fichier dans Téléchargements, Bureau, Temp"),
                 ("Programmes", "Chaque programme lancé est vérifié, les malwares stoppés"),
                 ("Démarrage", "Alerte si un programme s'ajoute au démarrage de Windows"),
                 ("Réseau", "Alerte si un programme ouvre un port (porte dérobée)")]
        for i, (t, d) in enumerate(items):
            c = tk.Frame(grid, bg=CARD)
            c.grid(row=i // 2, column=i % 2, sticky="nsew", padx=(0 if i % 2 == 0 else 8, 0),
                   pady=(0 if i < 2 else 8, 0))
            grid.columnconfigure(i % 2, weight=1)
            dot = tk.Canvas(c, width=12, height=12, bg=CARD, highlightthickness=0)
            dot.pack(anchor="w", padx=14, pady=(14, 0))
            tk.Label(c, text=t, bg=CARD, fg=TEXT, font=(FONT, 11, "bold")).pack(anchor="w", padx=14)
            tk.Label(c, text=d, bg=CARD, fg=MUTED, font=(FONT, 8), justify="left").pack(
                anchor="w", padx=14, pady=(2, 14))
            self.rt_items.append(dot)

        opt = tk.Frame(p, bg=BG)
        opt.pack(fill="x", pady=(12, 8))
        self.autostart_var = tk.BooleanVar(value=self.settings.get("autostart", False))
        tk.Checkbutton(opt, text="Lancer Malavax au démarrage de Windows (réduit)",
                       variable=self.autostart_var, command=self.toggle_autostart, bg=BG, fg=TEXT,
                       selectcolor=CARD, activebackground=BG, activeforeground=TEXT,
                       font=(FONT, 10), highlightthickness=0, bd=0).pack(side="left")
        FlatButton(opt, "Quitter Malavax", self.quit_app, bg=CARD, hover="#2a3552", fg=TEXT,
                   width=150, height=34, font_size=9).pack(side="right")
        FlatButton(opt, "Désinstaller", self.uninstall_app, bg=CARD, hover="#2a3552", fg=MUTED,
                   width=120, height=34, font_size=9).pack(side="right", padx=(0, 8))

        tk.Label(p, text="Journal", bg=BG, fg=MUTED, font=(FONT, 10, "bold")).pack(anchor="w",
                                                                                pady=(6, 4))
        self.journal = self._tree(p, [("time", "Heure", 80), ("type", "Événement", 230),
                                      ("detail", "Détail", 520)])
        self.journal.tag_configure("danger", foreground=DANGER)
        self.journal.tag_configure("warn", foreground=WARN)
        self.journal.tag_configure("info", foreground=MUTED)
        return p

    def _update_rt_ui(self):
        on = self.guardian.running.is_set()
        col = ACCENT if on else DANGER
        if hasattr(self, "rt_toggle"):
            t = self.rt_toggle
            t.delete("all")
            bgc = ACCENT if on else "#3a4560"
            t.create_oval(2, 2, 36, 36, fill=bgc, outline=bgc)
            t.create_oval(38, 2, 72, 36, fill=bgc, outline=bgc)
            t.create_rectangle(19, 2, 55, 36, fill=bgc, outline=bgc)
            x = 54 if on else 20
            t.create_oval(x - 14, 5, x + 14, 33, fill="white", outline="white")
            self.rt_title.config(text="Protection activée" if on else "Protection désactivée",
                                 fg=TEXT if on else DANGER)
            self.rt_sub.config(text="Votre PC est surveillé en continu." if on else
                               "Votre PC n'est plus surveillé. Cliquez sur l'interrupteur.")
            for d in self.rt_items:
                d.delete("all")
                d.create_oval(1, 1, 11, 11, fill=col, outline=col)
        if self.scan_only:
            self.rt_pill.config(text="● Fenêtre d'analyse ponctuelle", fg=MUTED)
            return
        self.rt_pill.config(text=("● Protection en temps réel activée" if on else
                                  "● Protection en temps réel désactivée"), fg=col)

    def toggle_realtime(self):
        if self.guardian.running.is_set():
            if not messagebox.askyesno("Malavax", "Désactiver la protection en temps réel ?"):
                return
            self.guardian.running.clear()
        else:
            self.guardian.running.set()
        self.settings["realtime"] = self.guardian.running.is_set()
        save_settings(self.settings)
        self._update_rt_ui()
        self._journal("info", "Protection " + ("activée" if self.settings["realtime"] else "désactivée"), "")

    def toggle_autostart(self):
        on = self.autostart_var.get()
        try:
            set_autostart(on)
        except OSError as e:
            messagebox.showerror("Malavax", str(e))
            self.autostart_var.set(not on)
            return
        self.settings["autostart"] = on
        save_settings(self.settings)

    def _journal(self, level, title, detail):
        self.journal.insert("", 0, values=(dt.datetime.now().strftime("%H:%M:%S"), title, detail),
                            tags=(level,))

    def _rt_event(self, level, title, detail, action):
        self._journal(level, title, detail)
        if self.settings.get("dnd") and level != "danger":
            return
        label, fn = None, None
        if action:
            kind = action[0]
            if kind == "quarantine":
                label = "Mettre en quarantaine"
                fn = lambda a=action: self._safe(lambda: quarantine(Path(a[1]), a[2]),
                                                 "Fichier mis en quarantaine", a[1])
            elif kind == "kill":
                label = "Arrêter le programme"

                def fn(a=action):
                    def go():
                        kill_pid(a[1])
                        if a[3] != "port" and a[2]:
                            time.sleep(0.3)
                            quarantine(Path(a[2]), a[3])
                    self._safe(go, "Programme arrêté", a[2] or f"PID {a[1]}")
            elif kind == "quarantine_many":
                label = "Mettre en quarantaine"

                def fn(a=action):
                    for exe in a[1]:
                        self._safe(lambda e=exe: quarantine(Path(e), "Rançongiciel probable"),
                                   "Mis en quarantaine", e)
            elif kind == "cam_block":
                label = "Bloquer et arrêter"

                def fn(a=action):
                    def go():
                        set_device_blocked(a[1], True)
                        for pid in pids_for_exe(a[2]):
                            kill_pid(pid)
                    self._safe(go, "Accès bloqué", a[2])
            elif kind == "device_known":
                label = "Voir les appareils"
                fn = lambda: (self.deiconify(), self.show_page("tool_net"))
            elif kind == "autostart":
                label = "Retirer du démarrage"
                fn = lambda a=action: self._safe(lambda: remove_autostart(a[1]),
                                                 "Retiré du démarrage", a[1].split("|")[-1])
        Toast(self, level, title, detail, label, fn)

    def _safe(self, fn, ok_title, detail):
        try:
            fn()
            self._journal("info", ok_title, detail)
        except Exception as e:
            self._journal("danger", "Action impossible", f"{detail} — {e}")

    def on_close(self):
        if not self.scan_only and self.guardian.running.is_set():
            self.iconify()
            if not self.told_minimized:
                self.told_minimized = True
                Toast(self, "ok", "Toujours actif",
                      "Malavax continue de vous protéger en arrière-plan. "
                      "Pour le fermer, utilisez « Quitter Malavax » dans l'onglet Temps réel.")
        else:
            self.destroy()

    def quit_app(self):
        if messagebox.askyesno("Malavax", "Quitter Malavax ? La protection en temps réel s'arrêtera."):
            self.destroy()

    def uninstall_app(self):
        if not messagebox.askyesno(
                "Désinstaller Malavax",
                "Désinstaller Malavax de ce PC ?\n\n"
                "Malavax va retirer ses fichiers pièges, son lancement au démarrage, son menu clic droit, "
                "le blocage des sites dans le fichier hosts et ses blocages dans le pare-feu, "
                "puis supprimer son dossier.\n\n"
                "Les réglages de sécurité de Windows que vous avez corrigés restent en place : "
                "ils protègent votre PC.\n\nWindows peut demander une autorisation administrateur.",
                icon="warning"):
            return
        remove_data = messagebox.askyesno(
            "Désinstaller Malavax",
            "Supprimer aussi vos réglages, le journal et la quarantaine ?\n\n"
            "Oui : tout est effacé (les fichiers en quarantaine sont des menaces, ils seront supprimés).\n"
            "Non : ils sont gardés pour une prochaine installation.")
        self.guardian.running.clear()
        self.guardian.canaries = {}          # sinon la suppression des pièges déclencherait l'alerte
        try:
            done, can_delete = uninstall_malavax(remove_data)
        except Exception as e:
            messagebox.showerror("Malavax", f"La désinstallation n'a pas pu se terminer : {e}")
            return
        if not remove_data:
            self.settings.update(autostart=False, context_menu=False)
            try:
                save_settings(self.settings)
            except OSError:
                pass
        deleted = schedule_self_delete(APP_DIR if can_delete else None, BASE_DIR if remove_data else None)
        msg = "Malavax est désinstallé.\n\n" + "\n".join("• " + d for d in done)
        if can_delete and deleted:
            msg += "\n\nSon dossier sera supprimé dans quelques secondes, après la fermeture."
        else:
            msg += (f"\n\nSupprimez vous-même le dossier de Malavax :\n{APP_DIR}")
            if IS_WIN:
                try:
                    subprocess.Popen(["explorer", "/select,", str(APP_DIR)])
                except OSError:
                    pass
        if not remove_data:
            msg += f"\n\nVos réglages et la quarantaine sont gardés dans :\n{BASE_DIR}"
        messagebox.showinfo("Malavax", msg)
        self.destroy()


    # ================================================================ OUTILS (interface)
    TOOLS = [
        ("tool_net", "Inspecteur réseau", "Appareils connectés à votre Wi-Fi\net sécurité de la box"),
        ("tool_cam", "Webcam & micro", "Qui utilise votre caméra et\nvotre micro, et blocage"),
        ("tool_ransom", "Anti-rançongiciel", "Fichiers pièges et dossiers\nprotégés"),
        ("tool_updates", "Logiciels obsolètes", "Mettre à jour vos programmes\npour boucher les failles"),
        ("tool_startup", "Démarrage", "Programmes lancés avec Windows"),
        ("tool_conns", "Connexions", "Programmes qui communiquent\navec Internet"),
        ("tool_pwd", "Mots de passe", "Votre mot de passe a-t-il fuité ?"),
        ("tool_shred", "Destructeur", "Effacer un fichier\nsans retour possible"),
        ("tool_web", "Protection Web", "Bloquer les sites malveillants\net réparer le fichier hosts"),
    ]

    def _page_tools(self):
        p = tk.Frame(self.main, bg=BG)
        tk.Label(p, text="Outils de sécurité", bg=BG, fg=TEXT, font=(FONT, 20, "bold")).pack(anchor="w")
        tk.Label(p, text="Les modules qu'on trouve dans les grandes suites (Avast, Bitdefender, Norton…).",
                 bg=BG, fg=MUTED, font=(FONT, 10)).pack(anchor="w", pady=(4, 14))
        grid = tk.Frame(p, bg=BG)
        grid.pack(fill="both", expand=True)
        for i, (key, t, d) in enumerate(self.TOOLS):
            c = tk.Frame(grid, bg=CARD, cursor="hand2")
            c.grid(row=i // 3, column=i % 3, sticky="nsew", padx=(0 if i % 3 == 0 else 8, 0), pady=(0, 8))
            grid.columnconfigure(i % 3, weight=1)
            l1 = tk.Label(c, text=t, bg=CARD, fg=TEXT, font=(FONT, 12, "bold"), anchor="w")
            l1.pack(fill="x", padx=16, pady=(16, 2))
            l2 = tk.Label(c, text=d, bg=CARD, fg=MUTED, font=(FONT, 9), anchor="w", justify="left")
            l2.pack(fill="x", padx=16, pady=(0, 16))
            for w in (c, l1, l2):
                w.bind("<Button-1>", lambda e, k=key: self.show_page(k))
                w.bind("<Enter>", lambda e, cc=c: self._hover_card(cc, True))
                w.bind("<Leave>", lambda e, cc=c: self._hover_card(cc, False))
        return p

    def _tool_frame(self, title, desc):
        p = tk.Frame(self.main, bg=BG)
        back = tk.Label(p, text="← Outils", bg=BG, fg=ACCENT, cursor="hand2", font=(FONT, 10, "bold"))
        back.pack(anchor="w")
        back.bind("<Button-1>", lambda e: self.show_page("tools"))
        tk.Label(p, text=title, bg=BG, fg=TEXT, font=(FONT, 20, "bold")).pack(anchor="w", pady=(6, 0))
        tk.Label(p, text=desc, bg=BG, fg=MUTED, font=(FONT, 10), wraplength=800,
                 justify="left").pack(anchor="w", pady=(4, 12))
        return p

    def _btn_row(self, parent, specs, pady=(12, 0)):
        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=pady)
        btns = []
        for label, cmd, primary in specs:
            w = max(120, 9 * len(label) + 30)
            b = (FlatButton(row, label, cmd, width=w) if primary else
                 FlatButton(row, label, cmd, bg=CARD, hover="#2a3552", fg=TEXT, width=w))
            b.pack(side="left", padx=(0, 10))
            btns.append(b)
        return btns

    def _info(self, parent, text="", color=MUTED, size=10):
        l = tk.Label(parent, text=text, bg=BG, fg=color, font=(FONT, size), wraplength=800,
                     justify="left", anchor="w")
        l.pack(fill="x", pady=(0, 8))
        return l

    def _bg(self, fn, done):
        def w():
            try:
                self.q.put(("call", done, fn(), None))
            except Exception as e:
                self.q.put(("call", done, None, e))
        threading.Thread(target=w, daemon=True).start()

    def _win_only(self, label):
        if not IS_WIN:
            label.config(text="Cet outil fonctionne sous Windows.", fg=WARN)
            return True
        return False

    # ---------------------------------------------------------- Inspecteur réseau
    def _page_tool_net(self):
        p = self._tool_frame("Inspecteur réseau",
                             "Vérifie la sécurité de votre Wi-Fi et liste les appareils connectés. "
                             "Un appareil que vous ne reconnaissez pas peut être un intrus (par exemple "
                             "un PC sous Kali) : changez alors le mot de passe Wi-Fi de votre box.")
        self.net_wifi = self._info(p, "", TEXT, 11)
        self.net_tree = self._tree(p, [("ip", "Adresse IP", 150), ("mac", "Adresse MAC", 170),
                                       ("status", "Statut", 420)])
        self.net_tree.tag_configure("new", foreground=WARN)
        self.net_tree.tag_configure("me", foreground=ACCENT)
        self._btn_row(p, [("Analyser le réseau", self.load_net, True),
                          ("C'est un de mes appareils", self.net_mark_known, False)])
        return p

    def load_net(self):
        if self._win_only(self.net_wifi):
            return
        self.net_wifi.config(text="Analyse du réseau en cours (environ 10 secondes)…", fg=MUTED)

        def work():
            info = wifi_info()
            ping_sweep()
            return info, lan_devices(), default_gateway(), local_ip()

        def done(r, err):
            if err:
                self.net_wifi.config(text=f"Erreur : {err}", fg=DANGER)
                return
            info, devs, gw, me = r
            if info:
                st, txt = info["verdict"]
                self.net_wifi.config(text=f"Wi-Fi « {info['ssid']} » — {info.get('auth', '?')} / "
                                          f"{info.get('cipher', '?')} — {txt}",
                                     fg=ACCENT if st == "ok" else DANGER)
            else:
                self.net_wifi.config(text="Connexion filaire (Ethernet) ou Wi-Fi non détecté.", fg=TEXT)
            known = set(self.settings.get("known_devices", []))
            self.net_tree.delete(*self.net_tree.get_children())
            if me:
                self.net_tree.insert("", "end", values=(me, "—", "Ce PC"), tags=("me",))
            for ip, mac in sorted(devs, key=lambda d: tuple(int(x) for x in d[0].split("."))):
                if ip == gw:
                    status, tag = "Votre box / routeur", "me"
                elif mac in known:
                    status, tag = "Appareil connu", ""
                else:
                    status, tag = "NOUVEAU — à vérifier", "new"
                if mac_is_random(mac) and ip != gw:
                    status += " (adresse aléatoire : sûrement un téléphone)"
                self.net_tree.insert("", "end", iid=mac, values=(ip, mac, status), tags=(tag,))
        self._bg(work, done)

    def net_mark_known(self):
        known = set(self.settings.get("known_devices", []))
        for mac in self.net_tree.selection():
            known.add(mac)
        self.settings["known_devices"] = sorted(known)
        save_settings(self.settings)
        self.load_net()

    # ---------------------------------------------------------- Webcam & micro
    def _page_tool_cam(self):
        p = self._tool_frame("Webcam & micro",
                             "Liste les programmes qui ont utilisé votre caméra ou votre micro. La protection "
                             "en temps réel vous prévient dès qu'un programme les allume. Le blocage coupe "
                             "l'accès pour tous les programmes de bureau (pratique contre les logiciels espions).")
        self.cam_info = self._info(p, "", TEXT, 11)
        self.cam_tree = self._tree(p, [("kind", "Appareil", 90), ("app", "Programme", 480),
                                       ("when", "Dernière utilisation", 160), ("now", "État", 90)])
        self.cam_tree.tag_configure("live", foreground=DANGER)
        self._btn_row(p, [("Actualiser", self.load_cam, False),
                          ("Bloquer / débloquer la webcam", lambda: self.cam_toggle("webcam"), True),
                          ("Bloquer / débloquer le micro", lambda: self.cam_toggle("microphone"), False),
                          ("Faire confiance au programme", self.cam_trust, False)])
        return p

    def load_cam(self):
        if self._win_only(self.cam_info):
            return
        cb, mb = device_blocked("webcam"), device_blocked("microphone")
        self.cam_info.config(text=f"Webcam : {'BLOQUÉE' if cb else 'autorisée'}   ·   "
                                  f"Micro : {'BLOQUÉ' if mb else 'autorisé'}", fg=TEXT)
        self.cam_tree.delete(*self.cam_tree.get_children())
        for kind, lab in (("webcam", "Webcam"), ("microphone", "Micro")):
            for name, when, live in device_usage(kind):
                self.cam_tree.insert("", "end", values=(lab, name, when.strftime("%d/%m %H:%M") if when else "—",
                                                        "EN COURS" if live else ""),
                                     tags=("live",) if live else ())

    def cam_toggle(self, kind):
        if not IS_WIN:
            return
        set_device_blocked(kind, not device_blocked(kind))
        self.load_cam()

    def cam_trust(self):
        allowed = set(self.settings.get("cam_allowed", []))
        for iid in self.cam_tree.selection():
            allowed.add(self.cam_tree.item(iid, "values")[1])
        self.settings["cam_allowed"] = sorted(allowed)
        save_settings(self.settings)
        messagebox.showinfo("Malavax", "Ces programmes ne déclencheront plus d'alerte.")

    # ---------------------------------------------------------- Anti-rançongiciel
    def _page_tool_ransom(self):
        p = self._tool_frame("Anti-rançongiciel",
                             "Malavax place des fichiers pièges cachés dans vos dossiers. Un rançongiciel qui "
                             "chiffre vos fichiers les touche forcément : Malavax arrête alors aussitôt les "
                             "programmes lancés récemment depuis des dossiers à risque. En complément, "
                             "l'« Accès contrôlé aux dossiers » de Windows Defender empêche les programmes "
                             "inconnus de modifier Documents, Images, Bureau…")
        self.ransom_info = self._info(p, "", TEXT, 11)
        self.ransom_tree = self._tree(p, [("path", "Fichier piège", 700), ("state", "État", 120)])
        self._btn_row(p, [("Actualiser", self.load_ransom, False),
                          ("Activer / désactiver les pièges", self.ransom_toggle, True),
                          ("Activer l'accès contrôlé (Defender)", self.ransom_cfa, False)])
        return p

    def load_ransom(self):
        on = self.settings.get("canaries", True)
        cfa = cfa_state() if IS_WIN else None
        other = third_party("AntiVirusProduct") if IS_WIN else ""
        cfa_txt = ("géré par " + other if other else
                   "ACTIVÉ" if cfa else "désactivé" if cfa is False else "non disponible")
        self.ransom_info.config(text=f"Fichiers pièges : {'actifs' if on else 'désactivés'}   ·   "
                                     f"Accès contrôlé aux dossiers : {cfa_txt}", fg=TEXT)
        self.ransom_tree.delete(*self.ransom_tree.get_children())
        for d in canary_dirs():
            f = d / CANARY_NAME
            self.ransom_tree.insert("", "end", values=(str(f), "en place" if f.exists() else "absent"))

    def ransom_toggle(self):
        on = not self.settings.get("canaries", True)
        self.settings["canaries"] = on
        save_settings(self.settings)
        if on:
            self.guardian.canaries = ensure_canaries()
        else:
            self.guardian.canaries = {}
            for d in canary_dirs():
                try:
                    (d / CANARY_NAME).unlink()
                except OSError:
                    pass
        self.load_ransom()

    def ransom_cfa(self):
        if not IS_WIN:
            return
        if third_party("AntiVirusProduct"):
            messagebox.showinfo("Malavax", "Votre antivirus (" + third_party("AntiVirusProduct") +
                                ") gère déjà cette protection.")
            return
        if messagebox.askyesno("Malavax", "Activer l'accès contrôlé aux dossiers ?\n\nCertains programmes "
                               "légitimes pourront être bloqués quand ils enregistrent dans Documents : "
                               "Windows vous proposera alors de les autoriser."):
            self._bg(lambda: run_elevated(["Set-MpPreference -EnableControlledFolderAccess Enabled"]),
                     lambda r, e: self.load_ransom())

    # ---------------------------------------------------------- Logiciels obsolètes
    def _page_tool_updates(self):
        p = self._tool_frame("Logiciels obsolètes",
                             "Les attaquants exploitent surtout des failles déjà corrigées dans les logiciels "
                             "pas à jour. Malavax utilise winget, le gestionnaire officiel de Windows.")
        self.upd_info = self._info(p, "Cliquez sur « Rechercher ».", MUTED)
        self.upd_tree = self._tree(p, [("name", "Logiciel", 330), ("id", "Identifiant", 250),
                                       ("ver", "Version installée", 130), ("new", "Nouvelle version", 130)])
        self._btn_row(p, [("Rechercher", self.load_updates, False),
                          ("Mettre à jour la sélection", self.upd_selected, False),
                          ("TOUT METTRE À JOUR", self.upd_all, True)])
        return p

    def load_updates(self):
        if self._win_only(self.upd_info):
            return
        self.upd_info.config(text="Recherche des mises à jour…", fg=MUTED)

        def done(rows, err):
            self.upd_tree.delete(*self.upd_tree.get_children())
            if rows is None:
                self.upd_info.config(text="winget est introuvable. Installez « Programme d'installation "
                                          "d'application » depuis le Microsoft Store.", fg=WARN)
                return
            for r in rows:
                self.upd_tree.insert("", "end", iid=r[1], values=r)
            self.upd_info.config(text=f"{len(rows)} logiciel(s) à mettre à jour." if rows else
                                 "Tous vos logiciels sont à jour.", fg=WARN if rows else ACCENT)
        self._bg(winget_upgrades, done)

    def upd_selected(self):
        for pid in self.upd_tree.selection():
            open_console("Malavax - mise à jour", f'winget upgrade --id "{pid}" -e '
                         "--accept-source-agreements --accept-package-agreements")

    def upd_all(self):
        open_console("Malavax - mises à jour",
                     "winget upgrade --all --accept-source-agreements --accept-package-agreements")

    # ---------------------------------------------------------- Démarrage
    def _page_tool_startup(self):
        p = self._tool_frame("Programmes au démarrage",
                             "Ces programmes se lancent avec Windows. Les malwares s'y installent pour "
                             "survivre au redémarrage. Retirez ceux que vous ne connaissez pas.")
        self.st_info = self._info(p)
        self.st_tree = self._tree(p, [("name", "Nom", 200), ("cmd", "Commande", 540), ("where", "Emplacement", 120)])
        self.st_tree.tag_configure("bad", foreground=DANGER)
        self.st_tree.tag_configure("sus", foreground=WARN)
        self._btn_row(p, [("Actualiser", self.load_startup, False),
                          ("Retirer du démarrage", self.startup_remove, True)])
        return p

    def load_startup(self):
        if self._win_only(self.st_info):
            return
        self.st_tree.delete(*self.st_tree.get_children())
        sigs = load_signatures()
        for key, (name, cmd) in autostart_entries().items():
            where = "Fichier" if key.startswith("file|") else key.split("|")[1]
            m = re.search(r'"([^"]+\.(?:exe|bat|cmd|vbs|js|ps1))"|(\S+\.(?:exe|bat|cmd|vbs|js|ps1))', cmd, re.I)
            tag = ()
            if m:
                exe = Path(m.group(1) or m.group(2))
                if exe.exists():
                    r = scan_file(exe, sigs)
                    if r and r[0] == "MALWARE":
                        tag = ("bad",)
                    elif r and r[0] == "SUSPECT":
                        tag = ("sus",)
            if re.search(r"(?i)powershell.*-e(nc)?\s|mshta|\\temp\\", cmd):
                tag = tag or ("sus",)
            self.st_tree.insert("", "end", iid=key, values=(name, cmd, where), tags=tag)
        self.st_info.config(text="Rouge = malware connu, orange = suspect.", fg=MUTED)

    def startup_remove(self):
        sel = self.st_tree.selection()
        if not sel or not messagebox.askyesno("Malavax", f"Retirer {len(sel)} programme(s) du démarrage ?"):
            return
        for key in sel:
            try:
                remove_autostart(key)
            except Exception as e:
                messagebox.showerror("Malavax", str(e))
        self.load_startup()

    # ---------------------------------------------------------- Connexions
    def _page_tool_conns(self):
        p = self._tool_frame("Connexions réseau",
                             "Les programmes actuellement connectés à Internet ou à votre réseau. Une porte "
                             "dérobée (par exemple une session Metasploit vers un PC sous Kali) apparaît ici.")
        self.cn_info = self._info(p)
        self.cn_tree = self._tree(p, [("prog", "Programme", 200), ("pid", "PID", 70),
                                      ("remote", "Destination", 220), ("alert", "Alerte", 380)])
        self.cn_tree.tag_configure("bad", foreground=DANGER)
        self._btn_row(p, [("Actualiser", self.load_conns, False),
                          ("Arrêter le programme", self.conn_kill, False),
                          ("Bloquer sur Internet", self.conn_block, True)])
        return p

    def load_conns(self):
        if self._win_only(self.cn_info):
            return

        def work():
            rows = []
            for _l, rip, rport, pid in tcp_connections():
                exe = proc_path(pid) or ""
                rows.append((exe, pid, rip, rport, connection_alert(rip, rport)))
            return rows

        def done(rows, err):
            self.cn_tree.delete(*self.cn_tree.get_children())
            for i, (exe, pid, rip, rport, why) in enumerate(sorted(rows, key=lambda r: (not r[4], r[0]))):
                self.cn_tree.insert("", "end", iid=f"{i}|{pid}|{exe}",
                                    values=(Path(exe).name if exe else "système", pid, f"{rip}:{rport}", why),
                                    tags=("bad",) if why else ())
            bad = sum(1 for r in rows if r[4])
            self.cn_info.config(text=f"{len(rows)} connexion(s), {bad} suspecte(s).",
                                fg=DANGER if bad else ACCENT)
        self._bg(work, done)

    def _sel_conns(self):
        out = []
        for iid in self.cn_tree.selection():
            _i, pid, exe = iid.split("|", 2)
            out.append((int(pid), exe))
        return out

    def conn_kill(self):
        for pid, exe in self._sel_conns():
            kill_pid(pid)
        self.load_conns()

    def conn_block(self):
        sel = [(p, e) for p, e in self._sel_conns() if e]
        if not sel or not messagebox.askyesno("Malavax", "Bloquer l'accès Internet de ce(s) programme(s) "
                                                        "dans le pare-feu Windows ?"):
            return
        for _pid, exe in sel:
            self._bg(lambda e=exe: block_program_internet(e), lambda r, err: None)

    # ---------------------------------------------------------- Mots de passe
    def _page_tool_pwd(self):
        p = self._tool_frame("Vérificateur de mots de passe",
                             "Vérifie si un mot de passe figure dans les fuites de données connues "
                             "(base Have I Been Pwned, plus de 900 millions de mots de passe). Votre mot de "
                             "passe n'est jamais envoyé : seuls les 5 premiers caractères de son empreinte "
                             "SHA-1 partent sur Internet (méthode « k-anonymat »).")
        row = tk.Frame(p, bg=BG)
        row.pack(fill="x", pady=(6, 10))
        self.pwd_entry = tk.Entry(row, show="•", font=(FONT, 13), bg=CARD, fg=TEXT, insertbackground=TEXT,
                                  relief="flat", width=34)
        self.pwd_entry.pack(side="left", ipady=8, padx=(0, 10))
        self.pwd_entry.bind("<Return>", lambda e: self.check_pwd())
        FlatButton(row, "Vérifier", self.check_pwd, width=130).pack(side="left")
        self.pwd_res = self._info(p, "", TEXT, 12)
        self.pwd_str = self._info(p, "", MUTED, 10)
        return p

    def check_pwd(self):
        pw = self.pwd_entry.get()
        if not pw:
            return
        st, txt = password_strength(pw)
        self.pwd_str.config(text="Solidité : " + txt, fg={"ok": ACCENT, "warn": WARN}.get(st, DANGER))
        self.pwd_res.config(text="Vérification…", fg=MUTED)

        def done(n, err):
            if err:
                self.pwd_res.config(text=f"Vérification impossible : {err}", fg=WARN)
            elif n:
                self.pwd_res.config(text=f"⚠ Ce mot de passe a fuité {n:,} fois. Changez-le partout où "
                                         "vous l'utilisez.".replace(",", " "), fg=DANGER)
            else:
                self.pwd_res.config(text="✓ Ce mot de passe n'apparaît dans aucune fuite connue.", fg=ACCENT)
        self._bg(lambda: pwned_count(pw), done)
        self.pwd_entry.delete(0, "end")

    # ---------------------------------------------------------- Destructeur
    def _page_tool_shred(self):
        p = self._tool_frame("Destructeur de fichiers",
                             "Écrase le contenu du fichier 3 fois avec des données aléatoires avant de le "
                             "supprimer : il ne pourra pas être récupéré avec un logiciel de récupération. "
                             "Sur un SSD, la garantie est moins forte (le disque gère lui-même l'écriture).")
        self.shred_info = self._info(p)
        self._btn_row(p, [("Choisir des fichiers à détruire…", self.shred_pick, True)], pady=(0, 0))
        return p

    def shred_pick(self):
        files = filedialog.askopenfilenames(title="Fichiers à détruire définitivement")
        if not files:
            return
        if not messagebox.askyesno("Malavax", f"Détruire définitivement {len(files)} fichier(s) ?\n\n"
                                             "Cette action est IRRÉVERSIBLE."):
            return
        done_n, errs = 0, []
        for f in files:
            try:
                shred_file(Path(f))
                done_n += 1
            except OSError as e:
                errs.append(f"{Path(f).name} : {e}")
        self.shred_info.config(text=f"{done_n} fichier(s) détruit(s)." + ("\n" + "\n".join(errs) if errs else ""),
                               fg=ACCENT if not errs else WARN)

    # ---------------------------------------------------------- Protection Web
    def _page_tool_web(self):
        p = self._tool_frame("Protection Web",
                             "Bloque l'accès à des milliers de sites qui diffusent des malwares (liste URLhaus "
                             "d'abuse.ch, mise à jour en continu) et aux serveurs pirates connus, pour tous vos "
                             "navigateurs et programmes. Vérifie aussi que votre fichier « hosts » n'a pas été "
                             "détourné (une technique de malware pour bloquer les antivirus ou imiter votre banque).")
        self.web_info = self._info(p, "", TEXT, 11)
        self.web_tree = self._tree(p, [("line", "Entrée suspecte du fichier hosts", 640), ("dom", "Domaine", 200)])
        self.web_tree.tag_configure("bad", foreground=DANGER)
        self._btn_row(p, [("Actualiser", self.load_web, False),
                          ("Activer / mettre à jour le blocage", lambda: self.web_block(True), True),
                          ("Désactiver le blocage", lambda: self.web_block(False), False),
                          ("Réparer le fichier hosts", self.web_repair, False)])
        return p

    def load_web(self):
        if self._win_only(self.web_info):
            return
        n = hosts_block_count()
        bad = hosts_suspicious()
        self.web_info.config(text=(f"Blocage actif : {n} sites malveillants bloqués." if n else
                                   "Blocage des sites malveillants : désactivé.") +
                             (f"   ·   ⚠ {len(bad)} entrée(s) suspecte(s) dans le fichier hosts." if bad else
                              "   ·   Fichier hosts sain."),
                             fg=DANGER if bad else (ACCENT if n else TEXT))
        self.web_tree.delete(*self.web_tree.get_children())
        for line, dom in bad:
            self.web_tree.insert("", "end", values=(line, dom), tags=("bad",))

    def web_block(self, on):
        if not IS_WIN:
            return
        self.web_info.config(text="Téléchargement de la liste et application (autorisation administrateur)…",
                             fg=MUTED)

        def done(r, err):
            if err:
                messagebox.showerror("Malavax", str(err))
            self.load_web()
        self._bg(lambda: hosts_set_blocking(on), done)

    def web_repair(self):
        if IS_WIN and hosts_suspicious() and messagebox.askyesno(
                "Malavax", "Retirer les entrées suspectes du fichier hosts ?"):
            self._bg(hosts_repair, lambda r, e: self.load_web())

    # ---------------------------------------------------------- page Blindage
    def _page_shield(self):
        p = tk.Frame(self.main, bg=BG)
        head = tk.Frame(p, bg=BG)
        head.pack(fill="x")
        left = tk.Frame(head, bg=BG)
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text="Blindage réseau", bg=BG, fg=TEXT,
                 font=(FONT, 20, "bold")).pack(anchor="w")
        self.audit_sub = tk.Label(left, text="Vérifie les points qu'un attaquant sur le même réseau "
                                  "(Kali, Nmap, Metasploit, Responder…) chercherait à exploiter.",
                                  bg=BG, fg=MUTED, font=(FONT, 10), wraplength=520, justify="left")
        self.audit_sub.pack(anchor="w", pady=(4, 0))
        self.score_lbl = tk.Label(head, text="", bg=BG, fg=ACCENT, font=(FONT, 30, "bold"))
        self.score_lbl.pack(side="right")

        btns = tk.Frame(p, bg=BG)
        btns.pack(fill="x", pady=(14, 12))
        self.audit_btn = FlatButton(btns, "Vérifier", self.run_audit, bg=CARD, hover="#2a3552",
                                    fg=TEXT, width=140)
        self.audit_btn.pack(side="left")
        self.fix_all_btn = FlatButton(btns, "TOUT SÉCURISER EN 1 CLIC", self.fix_all, width=280)
        self.fix_all_btn.pack(side="left", padx=10)

        wrap = tk.Frame(p, bg=BG)
        wrap.pack(fill="both", expand=True)
        cv = tk.Canvas(wrap, bg=BG, highlightthickness=0)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=cv.yview)
        self.check_list = tk.Frame(cv, bg=BG)
        self.check_list.bind("<Configure>", lambda e: cv.configure(scrollregion=cv.bbox("all")))
        win = cv.create_window((0, 0), window=self.check_list, anchor="nw")
        cv.bind("<Configure>", lambda e: cv.itemconfig(win, width=e.width))
        cv.configure(yscrollcommand=sb.set)
        cv.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        cv.bind_all("<MouseWheel>", lambda e: cv.yview_scroll(int(-e.delta / 120), "units"))

        self.check_rows = {}
        for cid, title, why, _fn, fix in SECURITY_CHECKS:
            row = tk.Frame(self.check_list, bg=CARD)
            row.pack(fill="x", pady=3)
            dot = tk.Canvas(row, width=22, height=22, bg=CARD, highlightthickness=0)
            dot.pack(side="left", padx=(16, 10), pady=14)
            txt = tk.Frame(row, bg=CARD)
            txt.pack(side="left", fill="x", expand=True, pady=8)
            tk.Label(txt, text=title, bg=CARD, fg=TEXT, font=(FONT, 11, "bold"),
                     anchor="w").pack(fill="x")
            st = tk.Label(txt, text="Pas encore vérifié", bg=CARD, fg=MUTED, font=(FONT, 9),
                          anchor="w")
            st.pack(fill="x")
            tk.Label(txt, text=why, bg=CARD, fg="#6b7590", font=(FONT, 8), anchor="w",
                     wraplength=520, justify="left").pack(fill="x")
            btn = None
            if fix:
                btn = FlatButton(row, "Corriger", lambda c=cid: self.fix_one(c), bg="#2a3552",
                                 hover="#34416a", fg=TEXT, width=100, height=32, font_size=9,
                                 parent_bg=CARD)
            self.check_rows[cid] = (dot, st, btn)
            self._set_dot(cid, "na", "Pas encore vérifié")
        return p

    def _set_dot(self, cid, state, detail):
        dot, st, btn = self.check_rows[cid]
        color = {"ok": ACCENT, "bad": DANGER, "warn": WARN}.get(state, "#4a5470")
        dot.delete("all")
        dot.create_oval(3, 3, 19, 19, fill=color, outline=color)
        st.config(text=detail, fg={"ok": ACCENT, "bad": DANGER, "warn": WARN}.get(state, MUTED))
        if btn:
            if state in ("bad", "warn"):
                btn.pack(side="right", padx=16)
            else:
                btn.pack_forget()

    def run_audit(self):
        if getattr(self, "auditing", False):
            return
        self.auditing = True
        self.audit_btn.set_enabled(False)
        self.fix_all_btn.set_enabled(False)
        self.score_lbl.config(text="…", fg=MUTED)
        for cid in self.check_rows:
            self._set_dot(cid, "na", "Vérification…")

        def work():
            res = {}
            for cid, _t, _w, fn, _f in SECURITY_CHECKS:
                try:
                    res[cid] = fn()
                except Exception as e:
                    res[cid] = ("na", f"Erreur : {e}")
                self.q.put(("audit_item", cid, res[cid]))
            self.q.put(("audit_done", res))
        threading.Thread(target=work, daemon=True).start()

    def _audit_done(self, res):
        self.auditing = False
        self.audit_btn.set_enabled(True)
        self.fix_all_btn.set_enabled(True)
        self.audit_results = res
        counted = [s for s, _ in res.values() if s != "na"]
        if not counted:
            self.score_lbl.config(text="—", fg=MUTED)
            self.audit_sub.config(text="Ces vérifications fonctionnent sous Windows.")
            return
        pts = sum(1 if s == "ok" else 0.5 if s == "warn" else 0 for s in counted)
        score = round(100 * pts / len(counted))
        col = ACCENT if score >= 85 else WARN if score >= 60 else DANGER
        self.score_lbl.config(text=f"{score}/100", fg=col)
        bad = sum(1 for s in counted if s == "bad")
        self.audit_sub.config(text=("Aucune faille critique détectée." if not bad else
                                    f"{bad} faille(s) à corriger. Cliquez sur « Tout sécuriser »."))

    def _fix_cmds(self, cids):
        cmds, opens = [], []
        for cid, _t, _w, _fn, fix in SECURITY_CHECKS:
            if cid in cids and fix:
                (opens if fix.startswith("OPEN:") else cmds).append(fix)
        return cmds, opens

    def _apply(self, cids):
        if not IS_WIN:
            messagebox.showinfo("Malavax", "Les corrections automatiques fonctionnent sous Windows.")
            return
        cmds, opens = self._fix_cmds(cids)
        if not cmds and not opens:
            return
        if cmds:
            if not messagebox.askyesno("Malavax", "Windows va demander l'autorisation administrateur "
                                       "pour appliquer les corrections. Continuer ?"):
                return
            self.fix_all_btn.set_enabled(False)

            def work():
                run_elevated(cmds)
                self.q.put(("fix_done",))
            threading.Thread(target=work, daemon=True).start()
        for o in opens:
            os.startfile(o[5:])

    def fix_one(self, cid):
        self._apply({cid})

    def fix_all(self):
        res = getattr(self, "audit_results", None)
        if not res:
            self.run_audit()
            return
        self._apply({c for c, (s, _) in res.items() if s in ("bad", "warn")})

    def _refresh_quarantine(self):
        self.q_tree.delete(*self.q_tree.get_children())
        for qid, e in load_index().items():
            self.q_tree.insert("", "end", iid=qid,
                               values=(qid, e["date"].replace("T", " "), e["original"], e["reason"]))

    # ---------------------------------------------------------- page Mises à jour & réglages
    def _page_settings(self):
        p = tk.Frame(self.main, bg=BG)
        tk.Label(p, text="Mises à jour & réglages", bg=BG, fg=TEXT,
                 font=(FONT, 20, "bold")).pack(anchor="w")
        stats = tk.Frame(p, bg=BG)
        stats.pack(fill="x", pady=(14, 6))
        self.stat_labels = {}
        for i, (key, label) in enumerate([("sigs", "empreintes de malwares"), ("yara", "moteur YARA"),
                                          ("upd", "dernière mise à jour")]):
            c = tk.Frame(stats, bg=CARD)
            c.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 8, 0))
            stats.columnconfigure(i, weight=1)
            v = tk.Label(c, text="…", bg=CARD, fg=ACCENT, font=(FONT, 16, "bold"), anchor="w",
                         wraplength=250, justify="left")
            v.pack(fill="x", padx=16, pady=(14, 0))
            tk.Label(c, text=label, bg=CARD, fg=MUTED, font=(FONT, 9), anchor="w").pack(fill="x", padx=16,
                                                                                        pady=(0, 14))
            self.stat_labels[key] = v
        self.upd_msg = self._info(p, "", MUTED, 9)
        self._btn_row(p, [("Mettre à jour maintenant", self.update_now, True),
                          ("Importer une liste d'empreintes…", self.import_sigs, False)], pady=(4, 14))

        opts = [("auto_update", "Mettre à jour les définitions automatiquement chaque jour"),
                ("usb_scan", "Analyser automatiquement les clés USB à l'insertion"),
                ("context_menu", "Ajouter « Analyser avec Malavax » au clic droit de l'Explorateur"),
                ("dnd", "Mode Ne pas déranger : seules les menaces graves s'affichent (jeux, films)")]
        self.opt_vars = {}
        for key, label in opts:
            v = tk.BooleanVar(value=self.settings.get(key, key != "dnd" and key != "context_menu"))
            tk.Checkbutton(p, text=label, variable=v, command=lambda k=key: self.toggle_opt(k), bg=BG, fg=TEXT,
                           selectcolor=CARD, activebackground=BG, activeforeground=TEXT, font=(FONT, 10),
                           highlightthickness=0, bd=0, anchor="w").pack(fill="x", pady=2)
            self.opt_vars[key] = v
        row = tk.Frame(p, bg=BG)
        row.pack(fill="x", pady=(6, 0))
        tk.Label(row, text="Analyse rapide automatique chaque jour à (HH:MM, vide = jamais) :", bg=BG, fg=TEXT,
                 font=(FONT, 10)).pack(side="left")
        self.daily_entry = tk.Entry(row, width=7, font=(FONT, 10), bg=CARD, fg=TEXT, insertbackground=TEXT,
                                    relief="flat")
        self.daily_entry.insert(0, self.settings.get("daily_scan", "12:30"))
        self.daily_entry.pack(side="left", padx=8, ipady=3)
        self.daily_entry.bind("<FocusOut>", lambda e: self.save_daily())
        self.daily_entry.bind("<Return>", lambda e: self.save_daily())

        tk.Label(p, bg=BG, fg="#5d6780", font=(FONT, 8), justify="left", wraplength=820, anchor="w",
                 text="Sources : règles de détection « signature-base » de Florian Roth / Nextron Systems "
                      "(licence Detection Rule License 1.1, github.com/Neo23x0/signature-base) · empreintes "
                      "MalwareBazaar et liste de sites URLhaus (abuse.ch) · fuites de mots de passe : "
                      f"Have I Been Pwned.\nDossier de Malavax : {BASE_DIR}").pack(fill="x", side="bottom")
        return p

    def _refresh_sigcount(self):
        self.stat_labels["sigs"].config(text=f"{len(load_signatures()):,}".replace(",", " "))
        self.stat_labels["yara"].config(text=YARA_STATE["text"],
                                        fg=ACCENT if YARA_STATE["files"] else WARN)
        lu = self.settings.get("last_update", "")
        self.stat_labels["upd"].config(text=lu.replace("T", " à ") if lu else "jamais")

    def update_now(self):
        self.upd_msg.config(text="Téléchargement des dernières définitions…", fg=MUTED)

        def done(msgs, err):
            self.settings["last_update"] = dt.datetime.now().isoformat(timespec="minutes")
            save_settings(self.settings)
            self.guardian.sigs = load_signatures()
            self.upd_msg.config(text=str(err) if err else " · ".join(msgs), fg=WARN if err else TEXT)
            self._refresh_sigcount()
        self._bg(update_definitions, done)

    def toggle_opt(self, key):
        on = self.opt_vars[key].get()
        if key == "context_menu":
            if not IS_WIN:
                return
            try:
                set_context_menu(on)
            except OSError as e:
                messagebox.showerror("Malavax", str(e))
                self.opt_vars[key].set(not on)
                return
        self.settings[key] = on
        save_settings(self.settings)

    def save_daily(self):
        v = self.daily_entry.get().strip()
        if v and not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", v):
            messagebox.showerror("Malavax", "Format attendu : HH:MM, par exemple 12:30")
            return
        self.settings["daily_scan"] = v
        save_settings(self.settings)

    def import_sigs(self):
        f = filedialog.askopenfilename(title="Liste d'empreintes SHA-256",
                                       filetypes=[("Texte / CSV", "*.txt *.csv"), ("Tous", "*.*")])
        if not f:
            return
        existing, added = load_signatures(), 0
        with open(SIG_FILE, "a", encoding="utf-8") as out:
            for line in Path(f).read_text(encoding="utf-8", errors="ignore").splitlines():
                m = re.search(r"\b([0-9a-fA-F]{64})\b", line)
                if m and m.group(1).lower() not in existing:
                    h = m.group(1).lower()
                    out.write(f"{h} Malware.Importe\n")
                    existing[h] = 1
                    added += 1
        _sig_cache["key"] = None
        self._refresh_sigcount()
        messagebox.showinfo("Malavax", f"{added} nouvelle(s) signature(s) importée(s).")

    # ---------------------------------------------------------- analyse
    def start_quick(self):
        self._start(quick_scan_targets(), "Analyse rapide")

    def start_full(self):
        self._start([Path.home()], "Analyse complète")

    def start_custom(self):
        d = filedialog.askdirectory(title="Choisir un dossier à analyser")
        if d:
            self._start([Path(d)], "Analyse de " + Path(d).name)

    def _start(self, targets, label):
        if self.scanning:
            return
        self.show_page("home")
        self.scanning = True
        self.findings = []
        self.stop_flag.clear()
        self.big_btn.set_enabled(False)
        self.cards.pack_forget()
        self.prog_frame.pack(fill="x", pady=(26, 0))
        self.prog.start(12)
        self.status_sub.config(text=label + " — vous pouvez continuer à utiliser votre PC.")
        threading.Thread(target=self._worker, args=(targets,), daemon=True).start()

    def stop_scan(self):
        self.stop_flag.set()

    def _worker(self, targets):
        sigs = load_signatures()
        n = 0
        for t in targets:
            for f in iter_files(t):
                if self.stop_flag.is_set():
                    break
                n += 1
                if n % 25 == 0:
                    self.q.put(("progress", n, str(f)))
                res = scan_file(f, sigs)
                if res and res[0] != "ERREUR":
                    self.q.put(("found", res[0], str(f), res[1]))
        self.q.put(("done", n, self.stop_flag.is_set()))

    def _poll(self):
        try:
            while True:
                msg = self.q.get_nowait()
                if msg[0] == "progress":
                    self.prog_count.config(text=f"{msg[1]} fichiers analysés")
                    self.prog_file.config(text=msg[2][-110:])
                elif msg[0] == "found":
                    self.findings.append(msg[1:])
                elif msg[0] == "done":
                    self._finish(msg[1], msg[2])
                elif msg[0] == "audit_item":
                    self._set_dot(msg[1], *msg[2])
                elif msg[0] == "audit_done":
                    self._audit_done(msg[1])
                elif msg[0] == "call":
                    msg[1](msg[2], msg[3])
                elif msg[0] == "show":
                    self.deiconify()
                    self.lift()
                    self.focus_force()
                elif msg[0] == "rt_event":
                    self._rt_event(*msg[1:])
                elif msg[0] == "rt_ready":
                    self._update_rt_ui()
                elif msg[0] == "rt_error":
                    self._journal("info", "Erreur interne", msg[1])
                elif msg[0] == "fix_done":
                    self.fix_all_btn.set_enabled(True)
                    self.run_audit()
        except queue.Empty:
            pass
        self.after(80, self._poll)

    def _finish(self, n, stopped):
        self.scanning = False
        self.prog.stop()
        self.prog_frame.pack_forget()
        self.cards.pack(fill="x", pady=(26, 0))
        self.big_btn.set_enabled(True)

        # Les malwares confirmés partent automatiquement en quarantaine
        auto = 0
        for item in list(self.findings):
            if item[0] == "MALWARE":
                try:
                    quarantine(Path(item[1]), item[2])
                    self.findings.remove(item)
                    auto += 1
                except OSError:
                    pass
        self._fill_results()

        mal = sum(1 for f in self.findings if f[0] == "MALWARE")
        sus = sum(1 for f in self.findings if f[0] == "SUSPECT")
        parts = [f"{n} fichiers analysés"]
        if auto:
            parts.append(f"{auto} menace(s) mise(s) en quarantaine automatiquement")
        if sus or mal:
            parts.append(f"{sus + mal} élément(s) à vérifier")
        txt = " · ".join(parts) + (" (analyse interrompue)" if stopped else "")
        self.status_sub.config(text=txt)
        self.res_summary.config(text=txt)

        self._log(n, auto)
        if self.state() == "iconic":
            Toast(self, "danger" if self.findings else "ok", "Analyse terminée", txt)
        if self.findings:
            self.show_page("results")
        elif auto:
            messagebox.showinfo("Malavax", f"{auto} menace(s) neutralisée(s). Votre PC est protégé.")

    def _log(self, n, auto):
        log = LOG_DIR / f"scan_{dt.datetime.now():%Y%m%d_%H%M%S}.txt"
        lines = [f"[{v}] {f} -> {d}" for v, f, d in self.findings]
        log.write_text(f"{n} fichiers, {auto} en quarantaine auto\n" + "\n".join(lines),
                       encoding="utf-8")

    def _fill_results(self):
        self.res_tree.delete(*self.res_tree.get_children())
        for i, (v, f, d) in enumerate(self.findings):
            self.res_tree.insert("", "end", iid=str(i), values=(v, f, d), tags=(v,))

    # ---------------------------------------------------------- actions
    def _quarantine_indices(self, idxs):
        done = 0
        for i in sorted(idxs, reverse=True):
            v, f, d = self.findings[i]
            try:
                quarantine(Path(f), d)
                self.findings.pop(i)
                done += 1
            except OSError as e:
                messagebox.showerror("Malavax", f"Impossible d'isoler {f}\n{e}")
        self._fill_results()
        self.res_summary.config(text=f"{done} fichier(s) mis en quarantaine.")

    def quarantine_all(self):
        self._quarantine_indices(range(len(self.findings)))

    def quarantine_selected(self):
        self._quarantine_indices([int(i) for i in self.res_tree.selection()])

    def ignore_selected(self):
        for i in sorted((int(i) for i in self.res_tree.selection()), reverse=True):
            self.findings.pop(i)
        self._fill_results()

    def restore_selected(self):
        sel = self.q_tree.selection()
        if not sel:
            return
        if not messagebox.askyesno("Malavax", "Restaurer ces fichiers ? Ne le faites que si vous "
                                              "êtes sûr qu'ils sont sans danger."):
            return
        for qid in sel:
            restore(qid)
        self._refresh_quarantine()

    def delete_selected(self):
        sel = self.q_tree.selection()
        if not sel:
            return
        if not messagebox.askyesno("Malavax", f"Supprimer définitivement {len(sel)} fichier(s) ? "
                                              "Cette action est irréversible."):
            return
        idx = load_index()
        for qid in sel:
            (QUAR_DIR / f"{qid}.quarantine").unlink(missing_ok=True)
            idx.pop(qid, None)
        save_index(idx)
        self._refresh_quarantine()


def migrate_from_miniav():
    """Ancien nom (MiniAV) : met à jour le lancement au démarrage et le menu clic droit."""
    if not IS_WIN:
        return
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            winreg.QueryValueEx(k, "Mini" + "AV")
        set_autostart(True)
        st = load_settings()
        st["autostart"] = True
        save_settings(st)
    except OSError:
        pass
    try:
        if load_settings().get("context_menu"):
            set_context_menu(True)
    except OSError:
        pass


def _listen(sock, app):
    while True:
        try:
            c, _ = sock.accept()
            c.close()
            app.q.put(("show",))
        except OSError:
            return


if __name__ == "__main__":
    ensure_dirs()
    if "--scan" in sys.argv and sys.argv.index("--scan") + 1 < len(sys.argv):
        MalavaxApp(scan_only=sys.argv[sys.argv.index("--scan") + 1]).mainloop()
        sys.exit(0)
    lock = single_instance()
    if lock is None:
        sys.exit(0)          # Malavax tourne déjà : on a simplement réaffiché sa fenêtre
    migrate_from_miniav()
    app = MalavaxApp()
    threading.Thread(target=_listen, args=(lock, app), daemon=True).start()
    if "--minimized" in sys.argv:
        app.iconify()
    app.mainloop()
