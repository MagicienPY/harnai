"""Recherche lexicale (TF-IDF) sur la base de connaissances, sans dependance externe.

La base est un fichier JSONL de chunks : {"id","source","titre","text"}.
Suffisant et rapide sur CPU ; pas d'embeddings, pas de GPU.
"""
import json
import math
import re
from collections import Counter

_MOT = re.compile(r"[a-zA-Z0-9\u00c0-\u024f]+", re.UNICODE)
# petite liste anti-bruit FR/EN
_VIDES = set(
    "le la les un une des de du d l et en a au aux dans sur pour par avec sans "
    "est sont ce cet cette que qui quoi dont ou où à the a an of to in on for "
    "and or is are be as at by it this that".split()
)


def _tokeniser(texte):
    return [m.lower() for m in _MOT.findall(texte) if m.lower() not in _VIDES and len(m) > 1]


class BaseConnaissances:
    def __init__(self, chemin):
        self.chemin = chemin
        self.docs = []          # liste de dicts chunk
        self._tf = []           # Counter par doc
        self._idf = {}          # idf par terme
        self._charger()
        self._indexer()

    def _charger(self):
        with open(self.chemin, encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if not ligne:
                    continue
                self.docs.append(json.loads(ligne))
        if not self.docs:
            raise ValueError(f"Base de connaissances vide : {self.chemin}")

    def _indexer(self):
        df = Counter()
        self._tf = []  # reconstruction complete (appelable plusieurs fois)
        for d in self.docs:
            toks = _tokeniser(d.get("text", ""))
            c = Counter(toks)
            self._tf.append(c)
            df.update(c.keys())
        n = len(self.docs)
        self._idf = {t: math.log((n + 1) / (freq + 1)) + 1 for t, freq in df.items()}

    def _vecteur(self, compteur):
        return {t: (1 + math.log(f)) * self._idf.get(t, 0.0) for t, f in compteur.items()}

    def ajouter_chunks(self, nouveaux):
        """Ajoute des chunks {id,source,titre,text} et reconstruit l'index. Renvoie le nb ajoute."""
        existants = {d.get("id") for d in self.docs}
        ajoutes = [d for d in nouveaux if d.get("id") not in existants]
        if ajoutes:
            self.docs.extend(ajoutes)
            self._indexer()
        return len(ajoutes)

    def chercher(self, requete, k=4):
        q = self._vecteur(Counter(_tokeniser(requete)))
        if not q:
            return []
        nq = math.sqrt(sum(v * v for v in q.values())) or 1.0
        scores = []
        for i, tf in enumerate(self._tf):
            dv = self._vecteur(tf)
            s = sum(q[t] * dv.get(t, 0.0) for t in q)
            if s <= 0:
                continue
            nd = math.sqrt(sum(v * v for v in dv.values())) or 1.0
            scores.append((s / (nq * nd), i))
        scores.sort(reverse=True)
        res = []
        for sc, i in scores[:k]:
            d = self.docs[i]
            res.append({
                "source": d.get("source", "?"),
                "titre": d.get("titre", ""),
                "score": round(sc, 3),
                "extrait": d.get("text", ""),
            })
        return res

    def document(self, source):
        """Reassemble le texte complet d'une source a partir de ses chunks."""
        morceaux = [d.get("text", "") for d in self.docs if d.get("source") == source]
        return "\n".join(morceaux)

    def sources(self):
        vus = []
        seen = set()
        for d in self.docs:
            s = d.get("source")
            if s and s not in seen:
                seen.add(s)
                vus.append(s)
        return vus
