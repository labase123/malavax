<p align="center">
  <img src="docs/assets/img/logo-cube.svg" alt="Logo Malavax" width="110">
</p>

<h1 align="center">Malavax</h1>
<p align="center"><strong>Antivirus open source pour Windows : analyse, surveillance en temps réel et blindage réseau en un clic.</strong></p>

<p align="center">
  <a href="https://labase123.github.io/malavax/">Site</a> ·
  <a href="https://github.com/labase123/malavax/releases/latest">Télécharger</a> ·
  <a href="SECURITY.md">Signaler une faille</a>
</p>

---

Malavax est un outil de sécurité gratuit pour Windows, qui détecte les malwares connus et verrouille en un clic les réglages réseau oubliés par les antivirus classiques. Il s'adresse aux particuliers et aux petites structures qui veulent comprendre et contrôler la sécurité de leur PC, sans jargon et sans abonnement.

> **Malavax complète Windows Defender, il ne le remplace pas.** Il réagit une à deux secondes après un événement, alors que Defender bloque avant. Gardez Defender ou votre antivirus activé.

![Écran d'accueil de Malavax](docs/assets/img/capture-accueil.png)

## Fonctions

| | |
|---|---|
| **Analyse en un clic** | Empreintes MD5, SHA-1 et SHA-256, 756 fichiers de règles YARA, contenu des archives, macros Office et raccourcis piégés. |
| **Temps réel** | Nouveaux fichiers, programmes lancés, ajouts au démarrage, ports ouverts, clés USB, webcam et micro. |
| **Blindage réseau** | Pare-feu, SMBv1, LLMNR, NetBIOS, Bureau à distance, UAC : une note sur 100 et une correction en un clic. |
| **Anti-rançongiciel** | Fichiers pièges et accès contrôlé aux dossiers de Windows. |
| **Outils** | Inspecteur Wi-Fi, webcam et micro, logiciels obsolètes (winget), démarrage, connexions, mots de passe fuités, destructeur, protection Web. |
| **Transparent** | Aucune télémétrie, aucune publicité, quarantaine réversible, chaque alerte dit pourquoi elle se déclenche. |

## Installation

1. Téléchargez **Malavax.zip** depuis la [dernière version](https://github.com/labase123/malavax/releases/latest).
2. Clic droit sur le zip, puis **Extraire tout**. Ne lancez pas Malavax depuis l'intérieur du zip.
3. Double-cliquez sur **Lancer Malavax.bat**. La première fois, Python 3.12 et le moteur YARA s'installent automatiquement.

Windows peut afficher « Éditeur inconnu » : l'application n'est pas encore signée numériquement.

**Désinstaller** (à partir de la version 2.3) : dans Malavax, onglet **Temps réel**, bouton **Désinstaller**. Malavax retire tout ce qu'il a ajouté (fichiers pièges, démarrage, clic droit, blocages) puis supprime son dossier.

### Depuis les sources

```bat
git clone https://github.com/labase123/malavax.git
cd malavax\app
python -m pip install --user yara-python
pythonw Malavax.pyw
```

Analyser un dossier directement : `pythonw Malavax.pyw --scan "C:\chemin\du\dossier"`

## Structure du dépôt

```
app/            l'application (Malavax.pyw, lanceurs, règles, icônes)
app/regles/     règles YARA et indicateurs signature-base (voir CREDITS.md)
docs/           le site vitrine, publié par GitHub Pages
.github/        publication du site, des versions, analyse CodeQL, Dependabot
```

## Technologies

Python 3.12 · Tkinter · YARA (yara-python) · règles signature-base · PowerShell et API Windows (ctypes)

## Contribuer

Les signalements de bugs et les propositions sont les bienvenus : voir [CONTRIBUTING.md](CONTRIBUTING.md).
Pour une faille de sécurité, n'ouvrez pas de ticket public : suivez [SECURITY.md](SECURITY.md).

Le code de Malavax a été écrit avec l'aide d'une intelligence artificielle (Claude, d'Anthropic), puis testé et relu.

## Soutenir Malavax

Malavax est gratuit et le restera. Si vous voulez soutenir son développement, un don par virement est le bienvenu :

- **IBAN** : BE45 6513 3713 1889
- **Bénéficiaire** : Malavax
- **BIC** : KEYTBEBB (Keytrade Bank)
- **Communication** : Don Malavax

Votre banque peut signaler que le nom ne correspond pas exactement : c'est normal, le compte est celui du développeur de Malavax.
Malavax ne vous demandera jamais vos codes bancaires.

## Licence

Malavax est distribué sous **GNU GPL-3.0** ([LICENSE](LICENSE)), sans aucune garantie.
Les règles de détection gardent leur propre licence : voir [CREDITS.md](CREDITS.md).
