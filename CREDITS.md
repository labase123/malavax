# Crédits

Malavax s'appuie sur le travail de projets ouverts. Merci à leurs auteurs.

| Composant | Auteur | Licence | Usage dans Malavax |
|---|---|---|---|
| [signature-base](https://github.com/Neo23x0/signature-base) | Florian Roth / Nextron Systems et contributeurs | [Detection Rule License 1.1](app/regles/LICENSE-signature-base.txt) | Règles YARA et indicateurs (`app/regles/`), mis à jour depuis GitHub |
| [yara-python](https://github.com/VirusTotal/yara-python) | VirusTotal | Apache-2.0 | Moteur d'analyse YARA (installé à part) |
| [MalwareBazaar](https://bazaar.abuse.ch/) et [URLhaus](https://urlhaus.abuse.ch/) | abuse.ch | Voir leurs conditions d'utilisation | Empreintes récentes et liste de sites malveillants, téléchargées par l'utilisateur |
| [Pwned Passwords](https://haveibeenpwned.com/Passwords) | Troy Hunt / Have I Been Pwned | CC BY 4.0 | Vérification des mots de passe fuités (méthode k-anonymat) |
| [Python](https://www.python.org/) | Python Software Foundation | PSF License | Langage et interface Tkinter |

Conformément à la Detection Rule License, chaque alerte YARA de Malavax affiche le nom de la règle et son auteur.
Les règles de signature-base restent sous leur propre licence et ne sont pas couvertes par la GPL de Malavax.
