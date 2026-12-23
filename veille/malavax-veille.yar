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
