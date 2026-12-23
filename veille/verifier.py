"""Vérifie les fichiers de veille : compilation YARA, format des empreintes,
et aucune alerte (score >= 60) sur un ensemble de fichiers sains."""
import os, re, sys, glob
import yara

ICI = os.path.dirname(os.path.abspath(__file__))
EXT = {"filename": "", "filepath": "", "extension": "", "filetype": "", "owner": ""}
erreurs = []

regles = yara.compile(filepath=os.path.join(ICI, "malavax-veille.yar"), externals=EXT)
print("Règles YARA : compilation OK")

src = open(os.path.join(ICI, "malavax-veille.yar"), encoding="utf-8").read()
for bloc in re.findall(r"rule\s+(\w+)[^{]*\{(.*?)\n\}", src, re.S):
    nom, corps = bloc
    for champ in ("author", "description", "date", "reference", "score"):
        if not re.search(rf"\b{champ}\s*=", corps):
            erreurs.append(f"{nom} : champ meta « {champ} » manquant")

for n, ligne in enumerate(open(os.path.join(ICI, "malavax-veille-hashes.txt"), encoding="utf-8"), 1):
    l = ligne.strip()
    if not l or l.startswith("#"):
        continue
    h = re.split(r"[;\s]+", l, maxsplit=1)[0]
    if not re.fullmatch(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", h):
        erreurs.append(f"empreintes ligne {n} : format invalide")

# Fichiers sains : Python, bibliothèques et binaires système du runner
sains = []
for motif in ("/usr/bin/*", "/usr/lib/x86_64-linux-gnu/*.so*", sys.prefix + "/lib/python3*/**/*.py"):
    sains += [f for f in glob.glob(motif, recursive=True) if os.path.isfile(f)]
sains = sains[:4000]
faux = 0
for f in sains:
    try:
        for m in regles.match(f, externals=EXT, timeout=10):
            if int(m.meta.get("score", 70)) >= 60:
                faux += 1
                erreurs.append(f"faux positif : {m.rule} sur {f}")
    except yara.Error:
        pass
print(f"Fichiers sains testés : {len(sains)}, fausses alertes : {faux}")

if erreurs:
    print("\n".join(erreurs[:50]))
    sys.exit(1)
print("Tout est bon.")
