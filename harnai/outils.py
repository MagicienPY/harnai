"""Les outils de l'agent.

Chaque outil = une fonction + une description (schema) injectee dans le prompt.
Les outils en lecture seule s'executent sans confirmation. L'outil d'ecriture
('rediger_rapport') est marque 'confirmation': True -> l'agent demande l'accord
humain avant de l'executer.
"""
import datetime as _dt
import html as _html
import os
import re
import subprocess
import urllib.parse
import urllib.request
from collections import Counter


class BoiteAOutils:
    def __init__(self, base, cfg):
        self.base = base
        self.cfg = cfg
        self.dossier_journaux = cfg["dossier_journaux"]
        self.dossier_rapports = cfg["dossier_rapports"]
        self.web_timeout = cfg.get("web_timeout", 12)
        self.cmd_timeout = cfg.get("cmd_timeout", 30)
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

    def chercher_web(self, question):
        """Recherche web (DuckDuckGo) : complete la base interne par des infos a jour."""
        entetes = {"User-Agent": "Mozilla/5.0 (compatible; HARNAI/1.0)",
                   "Accept-Language": "fr,en;q=0.8"}
        res = []
        derniere_err = None
        # 'lite' d'abord (stable), puis 'html' en secours
        for base in ("https://lite.duckduckgo.com/lite/",
                     "https://html.duckduckgo.com/html/"):
            url = base + "?" + urllib.parse.urlencode({"q": question})
            try:
                with urllib.request.urlopen(
                        urllib.request.Request(url, headers=entetes),
                        timeout=self.web_timeout) as r:
                    page = r.read().decode("utf-8", "replace")
            except Exception as e:  # noqa: BLE001
                derniere_err = e
                continue
            res = _parser_ddg(page)
            if res:
                break
        if not res and derniere_err:
            return f"Recherche web indisponible ({derniere_err}). Reponds avec la base interne."
        if not res:
            return "Aucun resultat web exploitable."
        lignes = []
        for i, (titre, snippet, lien) in enumerate(res[:5], 1):
            lignes.append(f"[{i}] {titre}\n{snippet}\n{lien}")
        return "\n\n".join(lignes)

    def executer_commande(self, commande):
        """Execute une commande shell (lecture/diagnostic). ECRITURE -> validation humaine."""
        try:
            p = subprocess.run(commande, shell=True, capture_output=True, text=True,
                               timeout=self.cmd_timeout, encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return f"Commande interrompue (depassement de {self.cmd_timeout}s)."
        except Exception as e:  # noqa: BLE001
            return f"Echec du lancement : {e}"
        sortie = (p.stdout or "") + (("\n[stderr]\n" + p.stderr) if p.stderr else "")
        sortie = sortie.strip() or "(aucune sortie)"
        if len(sortie) > 4000:
            sortie = sortie[:4000] + "\n... [tronque]"
        return f"code de sortie = {p.returncode}\n{sortie}"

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


def _parser_ddg(page):
    """Extrait (titre, snippet, lien) des resultats DuckDuckGo (endpoints 'lite' et 'html')."""
    def _nettoyer(s):
        return _html.unescape(re.sub(r"<[^>]+>", "", s)).strip()

    def _lien(h):
        h = _html.unescape(h)
        vrai = urllib.parse.parse_qs(urllib.parse.urlparse(h).query).get("uddg")
        return vrai[0] if vrai else h

    liens = []
    for m in re.finditer(
        r'<a\s[^>]*class=["\'](?:result__a|result-link)["\'][^>]*>(?P<titre>.*?)</a>',
        page, re.S,
    ):
        hm = re.search(r'href=["\'](?P<h>[^"\']+)["\']', m.group(0))
        titre = _nettoyer(m.group("titre"))
        if hm and titre:
            liens.append((titre, _lien(hm.group("h"))))

    snippets = [
        _nettoyer(s.group("s"))
        for s in re.finditer(
            r'class=["\'](?:result__snippet|result-snippet)["\'][^>]*>(?P<s>.*?)</(?:a|td)>',
            page, re.S,
        )
    ]

    resultats = []
    for i, (titre, lien) in enumerate(liens):
        resultats.append((titre, snippets[i] if i < len(snippets) else "", lien))
    return resultats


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
        "nom": "chercher_web",
        "description": "Recherche sur le web (DuckDuckGo) pour completer la base interne avec des informations a jour. A croiser avec chercher_procedure.",
        "parametres": {"question": "texte de la recherche web"},
        "confirmation": False,
    },
    {
        "nom": "rediger_rapport",
        "description": "Redige et enregistre un rapport Markdown. Action d'ecriture : demande une validation humaine.",
        "parametres": {"titre": "titre du rapport", "contenu": "corps en Markdown"},
        "confirmation": True,
    },
    {
        "nom": "executer_commande",
        "description": "Execute une commande shell sur la machine (diagnostic, inspection). Action sensible : demande une validation humaine pour CHAQUE commande.",
        "parametres": {"commande": "la commande a executer"},
        "confirmation": True,
    },
]


def construire(base, cfg):
    bo = BoiteAOutils(base, cfg)
    table = {s["nom"]: {"fn": getattr(bo, s["nom"]), **s} for s in SCHEMAS}
    return bo, table
