"""Ingestion de documents dans la base de connaissances (RAG).

Lit des fichiers (txt, md, log, csv, json, html ; pdf/docx si pypdf/python-docx
sont installes), les decoupe en chunks et les ajoute a base_connaissances
(JSONL : {id, source, titre, text}), en evitant les doublons.

Usage : python -m harnai.ingest <fichier_ou_dossier> [...]
"""
import hashlib
import json
import os
import sys

TEXTE_DIRECT = (".txt", ".md", ".log", ".csv", ".json", ".html", ".htm", ".xml", ".ini", ".conf")


def extraire_texte(chemin):
    """Texte d'un fichier. None si le format exige une dependance absente ; '' si vide/non lu."""
    ext = os.path.splitext(chemin)[1].lower()
    if ext in TEXTE_DIRECT:
        with open(chemin, encoding="utf-8", errors="replace") as f:
            return f.read()
    if ext == ".pdf":
        try:
            from pypdf import PdfReader
        except ImportError:
            return None
        try:
            r = PdfReader(chemin)
            return "\n".join((p.extract_text() or "") for p in r.pages)
        except Exception:  # noqa: BLE001
            return ""
    if ext == ".docx":
        try:
            import docx
        except ImportError:
            return None
        try:
            return "\n".join(p.text for p in docx.Document(chemin).paragraphs)
        except Exception:  # noqa: BLE001
            return ""
    return ""  # format non pris en charge


def decouper(texte, taille=1200, chevauchement=150):
    """Decoupe en morceaux d'environ `taille` caracteres avec recouvrement."""
    texte = texte.strip()
    if not texte:
        return []
    pas = max(taille - chevauchement, 1)
    return [texte[i:i + taille] for i in range(0, len(texte), pas)]


def fichiers_de(chemin):
    if os.path.isfile(chemin):
        return [chemin]
    out = []
    for racine, _, fics in os.walk(chemin):
        for f in fics:
            out.append(os.path.join(racine, f))
    return out


def _ids_existants(base_jsonl):
    ids = set()
    if os.path.exists(base_jsonl):
        with open(base_jsonl, encoding="utf-8") as f:
            for ligne in f:
                ligne = ligne.strip()
                if ligne:
                    try:
                        ids.add(json.loads(ligne).get("id"))
                    except json.JSONDecodeError:
                        pass
    return ids


def ingerer(chemin, base_jsonl, taille=1200, chevauchement=150):
    """Ingere un fichier ou dossier. Ecrit les nouveaux chunks dans base_jsonl."""
    candidats = []
    manquants, vides = set(), 0
    for fic in fichiers_de(chemin):
        txt = extraire_texte(fic)
        if txt is None:
            manquants.add(os.path.splitext(fic)[1].lower())
            continue
        if not txt.strip():
            vides += 1
            continue
        src = os.path.basename(fic)
        titre = os.path.splitext(src)[0]
        for morceau in decouper(txt, taille, chevauchement):
            cid = hashlib.md5((src + "\n" + morceau).encode("utf-8")).hexdigest()
            candidats.append({"id": cid, "source": src, "titre": titre, "text": morceau})

    existants = _ids_existants(base_jsonl)
    a_ajouter, vus = [], set()
    for c in candidats:
        if c["id"] not in existants and c["id"] not in vus:
            vus.add(c["id"])
            a_ajouter.append(c)

    if a_ajouter:
        os.makedirs(os.path.dirname(base_jsonl) or ".", exist_ok=True)
        with open(base_jsonl, "a", encoding="utf-8") as f:
            for c in a_ajouter:
                f.write(json.dumps(c, ensure_ascii=False) + "\n")

    return {"ajoutes": a_ajouter, "deja_presents": len(candidats) - len(a_ajouter),
            "formats_manquants": sorted(m for m in manquants if m), "vides_ignores": vides}


def main(argv=None):
    from .config import charger
    cfg = charger()
    args = list(argv if argv is not None else sys.argv[1:])
    if not args:
        print("Usage: python -m harnai.ingest <fichier_ou_dossier> [...]")
        return 1
    total = 0
    for ch in args:
        if not os.path.exists(ch):
            print(f"{ch}: introuvable")
            continue
        r = ingerer(ch, cfg["base_connaissances"])
        total += len(r["ajoutes"])
        extra = ""
        if r["formats_manquants"]:
            extra = f" | formats non lus (dependance manquante): {', '.join(r['formats_manquants'])}"
        print(f"{ch}: +{len(r['ajoutes'])} chunks (deja presents: {r['deja_presents']}){extra}")
    print(f"Total ajoute: {total} chunks -> {cfg['base_connaissances']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
