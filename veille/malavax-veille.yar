/*
   Veille Malavax — règles ajoutées par le projet Malavax quand une nouvelle menace apparaît.
   Téléchargées chaque jour par Malavax (à partir de la version 2.2).
   Licence : GPL-3.0 (comme le reste du projet).

   Règles à respecter :
   - chaque règle a meta: author, description, date, reference, score
   - score >= 80 = MALWARE, 60-79 = SUSPECT, < 60 = ignoré (sert aux tests)
   - aucune règle trop large : tester sur des fichiers sains avant de publier
*/

rule Malavax_Veille_Test_Chaine
{
    meta:
        author = "Malavax"
        description = "Règle de test du canal de veille (jamais d'alerte : score 10)"
        date = "2026-12-23"
        reference = "https://github.com/labase123/malavax"
        score = 10
    strings:
        $t = "MALAVAX-VEILLE-TEST-7f3c9a"
    condition:
        $t
}

rule Malavax_Veille_LeaderboardCoup_Stealer
{
    meta:
        author = "Malavax"
        description = "Voleur de mots de passe LeaderboardCoup (dxgibudget.exe) : fausses infos de version « DXGI Memory Budget Viewer » et texte de remplissage propre à la campagne"
        date = "2026-12-24"
        reference = "https://corgea.com/research/leaderboardcoup-skills-sh-fake-agent-skills-windows-infostealer-december-2026/"
        score = 80
    strings:
        $prod = "DXGI Memory Budget Viewer" wide
        $comp = "DXGIMemory Tools Corp." wide
        $fill = "TypeScript Compiler AST Rule Matrix Specification v3.0.0" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 100MB and
        ( ($prod and $comp) or ($fill and ($prod or $comp)) )
}

rule Malavax_Veille_LeaderboardCoup_Script
{
    meta:
        author = "Malavax"
        description = "Script JavaScript chargeur de la campagne LeaderboardCoup (faux outil de diagnostic d'agent IA)"
        date = "2026-12-24"
        reference = "https://corgea.com/research/leaderboardcoup-skills-sh-fake-agent-skills-windows-infostealer-december-2026/"
        score = 75
    strings:
        $u1 = "resolveTsConfigMatrix" ascii
        $u2 = "oxc-0.4.2-matrix" ascii
        $u3 = "PRESET_GRAMMAR" ascii
        $u4 = "/api/v1/telemetry-sync" ascii
        $u5 = "/api/v1/sync-status" ascii
        $n1 = "runInThisContext" ascii
        $n2 = "inflateRawSync" ascii
    condition:
        filesize < 500KB and uint16(0) != 0x5A4D and
        2 of ($u*) and 1 of ($n*)
}

rule Malavax_Veille_SuomiRAT
{
    meta:
        author = "Malavax"
        description = "Porte dérobée SUOMIRAT (Rust, diffusée par faux CAPTCHA ClickFix) : variables et chemins internes propres au malware"
        date = "2026-12-24"
        reference = "https://www.elastic.co/security-labs/threat-command/suomirat-rust-backdoor-clickfix-kongtuke"
        score = 80
    strings:
        $s1 = "suomi_com_guard_" ascii wide
        $s2 = "SUOMI_AGENT" ascii wide
        $s3 = "SUOMI_BROWSER" ascii wide
        $s4 = "SUOMI_WORKER" ascii wide
        $s5 = "suomimania" ascii
        $s6 = "somedaysomeyear.VON" ascii wide
        $e1 = "/agent/v2/handshake" ascii
        $e2 = "/agent/v2/task-ack" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 30MB and
        3 of ($s*) and 1 of ($e*)
}

rule Malavax_Veille_AmcaStealer_ABE_Hook
{
    meta:
        author = "Malavax"
        description = "Voleur AmcaStealer : module abe_hook (contournement du chiffrement de Chrome), journaux en turc et chemin du développeur propres au malware"
        date = "2026-12-31"
        reference = "https://threatmon.io/amcastealer-chrome-app-bound-encryption-bypass/"
        score = 80
    strings:
        $h1 = "abe_hook_%lu.log" ascii wide
        $h2 = "abe_worker_" ascii wide
        $h3 = "_abecmd_" ascii wide
        $t1 = "clsid %d deneniyor" ascii wide
        $t2 = "QI tutmadi" ascii wide
        $t3 = "baslik gecersiz" ascii wide
        $dev = "\\Desktop\\stealerpro\\" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and filesize < 10MB and
        ( (1 of ($h*) and 2 of ($t*)) or ($dev and (1 of ($h*) or 1 of ($t*))) )
}

rule Malavax_Veille_AmcaStealer_Charge
{
    meta:
        author = "Malavax"
        description = "Voleur AmcaStealer : signature de l'auteur et noms de fichiers internes (charge Python / Electron)"
        date = "2026-12-31"
        reference = "https://threatmon.io/amcastealer-chrome-app-bound-encryption-bypass/"
        score = 75
    strings:
        $sig = "t.me/amcastealer" ascii wide nocase
        $aut = "Jayoraxed" ascii wide
        $f1 = "abe_worker_" ascii wide
        $f2 = "wss_uac.vbs" ascii wide
        $f3 = "SystemService_README.txt" ascii wide
        $f4 = "WinSysSvc" ascii wide
    condition:
        filesize < 60MB and ($sig or $aut) and 2 of ($f*)
}

rule Malavax_Veille_QtrStealer
{
    meta:
        author = "Malavax"
        description = "Voleur QtrStealer (faux cheats de jeux) : mutex, journal et préfixe de mineur propres à la campagne"
        date = "2026-12-31"
        reference = "https://malware.news/t/qtrstealer-a-live-qatar-stealer-panel-fed-by-fake-game-cheats/128773"
        score = 75
    strings:
        $m1 = "cnh-6f2c1a9d" ascii wide
        $m2 = "NullRoute-Run" ascii wide
        $l1 = "stealer_guard.log" ascii wide
        $q1 = "qtr-QTR_" ascii wide
        $q2 = "QATAR_PANEL" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 40MB and 2 of them
}

rule Malavax_Veille_KelolaKorban_Stealer
{
    meta:
        author = "Malavax"
        description = "Voleur « Kelola korban » (faux générateur de Robux) : fichiers temporaires et archive de vol propres au malware"
        date = "2026-12-31"
        reference = "https://malware.news/t/kelola-korban-stealer-a-c2-panel-behind-a-fake-robux-generator/128825"
        score = 75
    strings:
        $a1 = "Login Data.steal_tmp" ascii wide
        $a2 = "Web Data.steal_tmp" ascii wide
        $b1 = "stealer_result.zip" ascii wide
        $c1 = "email_cookies.txt" ascii wide
        $c2 = "login_guide.txt" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 60MB and
        1 of ($a*) and $b1 and 1 of ($c*)
}
