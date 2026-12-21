# Politique de sécurité

## Versions prises en charge

Seule la dernière version publiée de Malavax reçoit des correctifs de sécurité.

## Signaler une faille

**N'ouvrez pas de ticket public pour une faille de sécurité.**

Utilisez le signalement privé de GitHub : onglet **Security** du dépôt, puis **Report a vulnerability**.
Merci d'indiquer :

- la version de Malavax et de Windows ;
- les étapes pour reproduire le problème ;
- l'impact possible (exécution de code, contournement de la détection, élévation de privilèges, fuite de données…).

Vous recevrez une première réponse sous 7 jours. Une fois la faille corrigée, elle sera publiée dans un avis de sécurité, avec vos remerciements si vous le souhaitez.

## Ce qui est concerné

- Le code de l'application (`app/`) et ses actions sur le système (quarantaine, registre, pare-feu, fichier hosts).
- Le site vitrine (`docs/`).

Les fausses alertes et les malwares non détectés ne sont pas des failles : signalez-les dans un ticket classique.
