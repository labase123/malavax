# Veille Malavax

Ce dossier contient les détections ajoutées par le projet quand une nouvelle menace apparaît.
Malavax (version 2.2 et plus) télécharge ces deux fichiers chaque jour :

- `malavax-veille.yar` : règles YARA ;
- `malavax-veille-hashes.txt` : empreintes de fichiers malveillants (`empreinte;Nom`).

Chaque changement passe par une pull request, est vérifié automatiquement
(compilation + test sur des fichiers sains), puis validé par le mainteneur avant fusion.
