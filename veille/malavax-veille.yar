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
