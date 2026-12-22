"""Tests hors-ligne : RAG, parsing JSON, outils, sandbox. Aucun appel au LLM."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harnai.agent import Agent, _extraire_json  # noqa: E402
from harnai.config import charger  # noqa: E402
from harnai.outils import construire  # noqa: E402
from harnai.rag import BaseConnaissances  # noqa: E402


def test_extraire_json():
    assert _extraire_json('{"reponse_finale": "ok"}')["reponse_finale"] == "ok"
    assert _extraire_json('```json\n{"outil":"x","arguments":{}}\n```')["outil"] == "x"
    assert _extraire_json('blabla {"outil": "y", "arguments": {"a": 1}} fin')["outil"] == "y"
    assert _extraire_json("pas de json") is None


def test_rag_trouve():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    res = base.chercher("entropie et detection de malware", k=3)
    assert res and res[0]["score"] > 0
    assert any("entrop" in r["extrait"].lower() for r in res)


def test_analyser_journal_et_sandbox():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    bo, table = construire(base, cfg)
    sortie = table["analyser_journal"]["fn"](chemin="exemple.log")
    assert "203.0.113.9" in sortie and "CRITICAL" in sortie
    # evasion hors du bac -> refus
    refus = table["analyser_journal"]["fn"](chemin="../../config.json")
    assert "refuse" in refus.lower()


def test_refus_ecriture_sans_validation():
    """Sans validation, rediger_rapport ne doit PAS ecrire de fichier."""
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    avant = set(os.listdir(cfg["dossier_rapports"]))

    class FauxClient:
        def __init__(self):
            self.i = 0
        def chat(self, messages, **k):
            self.i += 1
            if self.i == 1:
                return '{"outil":"rediger_rapport","arguments":{"titre":"T","contenu":"C"}}'
            return '{"reponse_finale":"termine"}'

    agent = Agent(FauxClient(), table, cfg,
                  demandeur_validation=lambda n, a: False)  # refuse tout
    r = agent.repondre("ecris un rapport")
    apres = set(os.listdir(cfg["dossier_rapports"]))
    assert r["reponse"] == "termine"
    assert avant == apres, "aucun fichier ne doit etre cree quand la validation refuse"


def test_validation_approuvee_ecrit():
    """Avec validation=oui, rediger_rapport doit creer exactement un fichier."""
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    avant = set(os.listdir(cfg["dossier_rapports"]))

    class FauxClient:
        def __init__(self):
            self.i = 0
        def chat(self, messages, **k):
            self.i += 1
            if self.i == 1:
                return ('{"outil":"rediger_rapport","arguments":'
                        '{"titre":"Test Incident","contenu":"Corps de test."}}')
            return '{"reponse_finale":"ecrit"}'

    agent = Agent(FauxClient(), table, cfg, demandeur_validation=lambda n, a: True)
    r = agent.repondre("ecris un rapport")
    apres = set(os.listdir(cfg["dossier_rapports"]))
    nouveaux = apres - avant
    assert r["reponse"] == "ecrit"
    assert len(nouveaux) == 1, f"un seul fichier attendu, obtenu : {nouveaux}"
    for f in nouveaux:
        os.remove(os.path.join(cfg["dossier_rapports"], f))  # nettoyage


def test_boucle_outil_puis_reponse():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)

    class FauxClient:
        def __init__(self):
            self.i = 0
        def chat(self, messages, **k):
            self.i += 1
            if self.i == 1:
                return '{"outil":"chercher_procedure","arguments":{"question":"entropie"}}'
            # verifie que le resultat de l'outil est bien revenu dans le contexte
            assert any("Resultat de chercher_procedure" in m["content"] for m in messages)
            return '{"reponse_finale":"ok avec contexte"}'

    agent = Agent(FauxClient(), table, cfg)
    r = agent.repondre("c'est quoi l'entropie ?")
    assert r["reponse"] == "ok avec contexte" and r["tours"] == 2


if __name__ == "__main__":
    import traceback
    n = f = 0
    for nom, fn in sorted(globals().items()):
        if nom.startswith("test_") and callable(fn):
            n += 1
            try:
                fn()
                print(f"OK   {nom}")
            except Exception:  # noqa: BLE001
                f += 1
                print(f"FAIL {nom}")
                traceback.print_exc()
    print(f"\n{n - f}/{n} tests passes")
    raise SystemExit(1 if f else 0)
