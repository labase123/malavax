# Historique des versions

## 2.2 — veille Malavax

- Malavax télécharge chaque jour les règles de « veille Malavax » (dossier `veille/` du dépôt) en plus des règles signature-base et de MalwareBazaar.
- Une règle de veille qui ne compile pas est ignorée : la version précédente est conservée.
- Les alertes indiquent la source de la détection (signature-base ou veille Malavax).

## 2.1 — première version publique

- Nouveau nom : MiniAV devient **Malavax**, avec son logo. Les réglages et la quarantaine de MiniAV sont repris automatiquement.
- Les raccourcis normaux vers PowerShell ou l'invite de commandes ne déclenchent plus d'alerte.
- Les grosses archives (modules Python, mises à jour de jeux) ne sont plus signalées pour leurs fichiers JavaScript.
- Malavax n'analyse plus jamais ses propres règles de détection.
