# Historique des versions

## 2.3 — correctif de fausse alerte et bouton Désinstaller

- Correctif : quand il y a deux dossiers Malavax sur le PC (ancien dossier, « Malavax 2 »…), Malavax ne signale plus la liste d'indicateurs de l'autre dossier (`regles\iocs\hash-iocs.txt`) comme suspecte. C'était une fausse alerte.
- Nouveau bouton **Désinstaller** (onglet Temps réel) : retire les fichiers pièges, le lancement au démarrage, le menu clic droit, le blocage des sites (fichier hosts), les blocages du pare-feu et de la webcam/du micro, puis supprime le dossier de Malavax (et, si vous le voulez, vos réglages et la quarantaine). Les réglages de sécurité de Windows corrigés par Malavax restent en place.

## 2.2 — veille Malavax

- Malavax télécharge chaque jour les règles de « veille Malavax » (dossier `veille/` du dépôt) en plus des règles signature-base et de MalwareBazaar.
- Une règle de veille qui ne compile pas est ignorée : la version précédente est conservée.
- Les alertes indiquent la source de la détection (signature-base ou veille Malavax).

## 2.1 — première version publique

- Nouveau nom : MiniAV devient **Malavax**, avec son logo. Les réglages et la quarantaine de MiniAV sont repris automatiquement.
- Les raccourcis normaux vers PowerShell ou l'invite de commandes ne déclenchent plus d'alerte.
- Les grosses archives (modules Python, mises à jour de jeux) ne sont plus signalées pour leurs fichiers JavaScript.
- Malavax n'analyse plus jamais ses propres règles de détection.
