"""Les outils de l'agent.

Chaque outil = une fonction + une description (schema) injectee dans le prompt.
Les outils en lecture seule s'executent sans confirmation. L'outil d'ecriture
('rediger_rapport') est marque 'confirmation': True -> l'agent demande l'accord
humain avant de l'executer.
"""
import datetime as _dt
import os
import re
from collections import Counter


class BoiteAOutils:
    def __init__(self, base, cfg):
        self.base = base
        self.cfg = cfg
        self.dossier_journaux = cfg["dossier_journaux"]
        self.dossier_rapports = cfg["dossier_rapports"]
        os.makedirs(self.dossier_rapports, exist_ok=True)

    # ------------------------------------------------------------------ outils

    def chercher_procedure(self, question):
        """Cherche dans les procedures/documents internes de cybersecurite."""
        res = self.base.chercher(question, k=4)
        if not res:
            return "Aucun passage pertinent trouve dans la base."
        lignes = []
        for i, r in enumerate(res, 1):
            extrait = r["extrait"][:700].strip()
            lignes.append(
                f"[{i}] source={r['source']} (score {r['score']})\n{extrait}"
            )
        return "\n\n".join(lignes)

    def lire_rapport(self, source):
        """Renvoie le texte complet d'un document de la base, par son nom de source."""
        txt = self.base.document(source)
        if not txt:
            dispo = ", ".join(self.base.sources()[:20])
            return f"Source '{source}' introuvable. Exemples disponibles : {dispo} ..."
        return txt[:6000]

    def analyser_journal(self, chemin):
        """Analyse un fichier de log (lecture seule), confine au dossier des journaux."""
        plein = self._resoudre_sous(self.dossier_journaux, chemin)
        if plein is None:
            return (f"Acces refuse : '{chemin}' est hors du dossier autorise. "
                    f"Donne seulement un nom de fichier. {self._lister_journaux()}")
        if not os.path.isfile(plein):
            return (f"Fichier introuvable : '{chemin}'. N'ajoute pas de sous-dossier. "
                    f"{self._lister_journaux()}")
        with open(plein, encoding="utf-8", errors="replace") as f:
            lignes = f.readlines()
        niveaux = Counter()
        ips = Counter()
        exemples_err = []
        rx_niv = re.compile(r"\b(ERROR|ERREUR|WARN|WARNING|CRITICAL|FAIL|DENIED|REFUS)\b", re.I)
        rx_ip = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
        for l in lignes:
            m = rx_niv.search(l)
            if m:
                niveaux[m.group(1).upper()] += 1
                if len(exemples_err) < 5:
                    exemples_err.append(l.strip()[:200])
            for ip in rx_ip.findall(l):
                ips[ip] += 1
        out = [f"{len(lignes)} lignes analysees dans {os.path.basename(plein)}."]
        if niveaux:
            out.append("Niveaux : " + ", ".join(f"{k}={v}" for k, v in niveaux.most_common()))
        if ips:
            out.append("Top IP : " + ", ".join(f"{ip}({n})" for ip, n in ips.most_common(5)))
        if exemples_err:
            out.append("Exemples :\n- " + "\n- ".join(exemples_err))
        return "\n".join(out)

    def rediger_rapport(self, titre, contenu):
        """Ecrit un rapport Markdown dans le dossier des rapports. (ecriture -> confirmation)"""
        slug = re.sub(r"[^a-z0-9]+", "-", titre.lower()).strip("-") or "rapport"
        horo = _dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        nom = f"{horo}_{slug}.md"
        plein = os.path.join(self.dossier_rapports, nom)
        entete = f"# {titre}\n\n_Genere le {_dt.datetime.now():%Y-%m-%d %H:%M} par HARNAI_\n\n"
        with open(plein, "w", encoding="utf-8") as f:
            f.write(entete + contenu + "\n")
        return f"Rapport ecrit : {plein}"

    # ------------------------------------------------------------------ utils

    def _lister_journaux(self):
        try:
            fichiers = [f for f in os.listdir(self.dossier_journaux)
                        if os.path.isfile(os.path.join(self.dossier_journaux, f))]
        except OSError:
            fichiers = []
        return "Fichiers disponibles : " + (", ".join(fichiers) if fichiers else "(aucun)")

    @staticmethod
    def _resoudre_sous(dossier_base, relatif):
        """Empeche la sortie du dossier autorise (pas de '..' ni chemin absolu echappe)."""
        base = os.path.realpath(dossier_base)
        cible = os.path.realpath(os.path.join(base, relatif))
        if cible == base or cible.startswith(base + os.sep):
            return cible
        return None


# Schemas presentes au modele (nom, description, parametres, confirmation)
SCHEMAS = [
    {
        "nom": "chercher_procedure",
        "description": "Cherche des passages pertinents dans la base documentaire cyber interne.",
        "parametres": {"question": "texte de la recherche"},
        "confirmation": False,
    },
    {
        "nom": "lire_rapport",
        "description": "Lit le texte complet d'un document de la base, identifie par son nom de source.",
        "parametres": {"source": "nom de la source, ex: 'MalDev.pdf'"},
        "confirmation": False,
    },
    {
        "nom": "analyser_journal",
        "description": "Analyse en lecture seule un fichier de log (niveaux, IP, erreurs). Confine au dossier des journaux.",
        "parametres": {"chemin": "chemin du fichier relatif au dossier des journaux"},
        "confirmation": False,
    },
    {
        "nom": "rediger_rapport",
        "description": "Redige et enregistre un rapport Markdown. Action d'ecriture : demande une validation humaine.",
        "parametres": {"titre": "titre du rapport", "contenu": "corps en Markdown"},
        "confirmation": True,
    },
]


def construire(base, cfg):
    bo = BoiteAOutils(base, cfg)
    table = {s["nom"]: {"fn": getattr(bo, s["nom"]), **s} for s in SCHEMAS}
    return bo, table
