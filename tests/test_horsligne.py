"""Tests hors-ligne : RAG, parsing JSON, outils, sandbox. Aucun appel au LLM."""
import functools
import http.server
import os
import socket
import socketserver
import sys
import tempfile
import threading
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from harnai.agent import Agent, _extraire_json  # noqa: E402
from harnai.config import charger  # noqa: E402
from harnai.llm import ClientOllama, ErreurOllama  # noqa: E402
from harnai.outils import (  # noqa: E402
    construire, _parser_ddg, _parser_ports, _parser_chemins, _formater_cve, _ioc)
from harnai.rag import BaseConnaissances  # noqa: E402


# ---- Helpers pour les tests reseau (robustes meme machine chargee) ----
class _Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def _serveur(dossier):
    """Demarre un serveur HTTP local et attend qu'il reponde. Renvoie (httpd, port)."""
    handler = functools.partial(_Quiet, directory=dossier)
    httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
    port = httpd.server_address[1]
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    for _ in range(80):  # attendre la disponibilite (jusqu'a ~8 s)
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2).read(1)
            break
        except Exception:  # noqa: BLE001
            time.sleep(0.1)
    return httpd, port


def _cfg_genereux():
    """Config avec des delais larges : evite les faux echecs quand le CPU est sature."""
    cfg = dict(charger())
    cfg["http_timeout"] = 30
    cfg["dirb_timeout"] = 25
    cfg["dirb_workers"] = 4
    return cfg


def _reessayer(fn, cond, n=5, pause=0.5):
    """Rappelle fn jusqu'a ce que cond(resultat) soit vrai (ou n essais)."""
    out = ""
    for _ in range(n):
        out = fn()
        if cond(out):
            return out
        time.sleep(pause)
    return out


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


def test_parser_ddg():
    page = (
        '<div><a class="result__a" href="https://duckduckgo.com/l/?uddg=https%3A%2F%2F'
        'exemple.org%2Fa">Titre &amp; un</a>'
        '<a class="result__snippet" href="x">Un <b>extrait</b> de texte.</a></div>'
        '<div><a class="result__a" href="https://exemple.net/b">Deuxieme</a>'
        '<a class="result__snippet" href="y">Autre extrait.</a></div>'
    )
    res = _parser_ddg(page)
    assert len(res) == 2
    assert res[0][0] == "Titre & un"
    assert res[0][1] == "Un extrait de texte."
    assert res[0][2] == "https://exemple.org/a"  # lien decode depuis uddg


def test_executer_commande_direct():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    out = table["executer_commande"]["fn"](commande="echo harnai_ok")
    assert "harnai_ok" in out and "code de sortie = 0" in out


def test_executer_commande_bloquee_sans_validation():
    """Si la validation refuse, la commande ne doit PAS s'executer (pas de fichier cree)."""
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    marqueur = os.path.join(cfg["dossier_rapports"], "ne_doit_pas_exister.txt")
    if os.path.exists(marqueur):
        os.remove(marqueur)
    cmd = f'echo x > "{marqueur}"'

    class FauxClient:
        def __init__(self):
            self.i = 0
        def chat(self, messages, **k):
            self.i += 1
            if self.i == 1:
                return ('{"outil":"executer_commande","arguments":'
                        '{"commande":%s}}' % __import__("json").dumps(cmd))
            return '{"reponse_finale":"fini"}'

    agent = Agent(FauxClient(), table, cfg, demandeur_validation=lambda n, a: False)
    agent.repondre("lance la commande")
    existe = os.path.exists(marqueur)
    if existe:
        os.remove(marqueur)
    assert not existe, "la commande refusee ne doit rien executer"


def test_parser_ports():
    assert _parser_ports("80,443,8000-8002") == [80, 443, 8000, 8001, 8002]
    assert _parser_ports("22, 22, 80") == [22, 80]          # dedup
    assert _parser_ports("70000,abc,443") == [443]          # borne + non-numerique


def test_resoudre_dns_localhost():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    out = table["resoudre_dns"]["fn"](hote="localhost")
    assert "127.0.0.1" in out


def test_scan_ports_localhost():
    """Ouvre un port d'ecoute puis verifie que le scan le voit ouvert."""
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    bo, table = construire(base, cfg)
    bo.scan_timeout = 3.0  # robuste meme si la machine est chargee
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    try:
        out = _reessayer(
            lambda: table["scan_ports"]["fn"](hote="127.0.0.1", ports=str(port)),
            lambda o: f"{port}/tcp" in o, n=5)
        assert f"{port}/tcp" in out and "ouvert" in out.lower()
    finally:
        srv.close()


def test_nmap_outil_cable():
    """L'outil nmap_scan existe et renvoie une chaine (scan reel si installe, sinon aide)."""
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    bo, table = construire(base, cfg)
    assert "nmap_scan" in table
    bo._nmap = None  # force le chemin "non installe" (deterministe)
    from harnai import outils
    # on simule l'absence de nmap pour tester le message d'aide
    sauve = outils.shutil.which
    outils.shutil.which = lambda n: None
    try:
        out = table["nmap_scan"]["fn"](cible="127.0.0.1")
    finally:
        outils.shutil.which = sauve
    assert isinstance(out, str) and "nmap" in out.lower()


def test_ingest_decouper_et_ingerer():
    import tempfile
    from harnai.ingest import decouper, ingerer

    # decoupage avec recouvrement
    morceaux = decouper("a" * 2500, taille=1000, chevauchement=100)
    assert len(morceaux) == 3 and all(len(m) <= 1000 for m in morceaux)
    assert decouper("   ") == []

    d = tempfile.mkdtemp()
    doc = os.path.join(d, "note.txt")
    with open(doc, "w", encoding="utf-8") as f:
        f.write("Le pivoting consiste a rebondir depuis une machine compromise.")
    base_jsonl = os.path.join(d, "base.jsonl")
    r1 = ingerer(doc, base_jsonl)
    assert len(r1["ajoutes"]) >= 1
    r2 = ingerer(doc, base_jsonl)          # 2e passage : tout en doublon
    assert len(r2["ajoutes"]) == 0 and r2["deja_presents"] >= 1


def test_indexer_document_rend_cherchable():
    """Apres indexation, chercher_procedure doit retrouver le nouveau contenu."""
    import tempfile
    d = tempfile.mkdtemp()
    base_jsonl = os.path.join(d, "base.jsonl")
    with open(base_jsonl, "w", encoding="utf-8") as f:
        f.write('{"id":"x0","source":"seed","titre":"seed","text":"contenu initial"}\n')
    cfg = dict(charger())
    cfg["base_connaissances"] = base_jsonl
    base = BaseConnaissances(base_jsonl)
    _, table = construire(base, cfg)

    doc = os.path.join(d, "xss.txt")
    with open(doc, "w", encoding="utf-8") as f:
        f.write("Le terme zorblax7 designe une faille fictive pour ce test unitaire.")
    out = table["indexer_document"]["fn"](chemin=doc)
    assert "ajoute" in out.lower()
    res = base.chercher("zorblax7", k=3)
    assert res and any("zorblax7" in r["extrait"] for r in res)


def test_formater_cve_tri_et_cvss():
    data = {"vulnerabilities": [
        {"cve": {"id": "CVE-2021-0001", "published": "2021-03-01T00:00:00",
                 "descriptions": [{"lang": "en", "value": "Faille mineure."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.3,
                             "baseSeverity": "MEDIUM"}}]}}},
        {"cve": {"id": "CVE-2021-9999", "published": "2021-09-09T00:00:00",
                 "descriptions": [{"lang": "en", "value": "RCE critique."}],
                 "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8,
                             "baseSeverity": "CRITICAL"}}]}}},
    ]}
    out = _formater_cve("Apache 2.4.49", data, 8)
    # la critique (9.8) doit apparaitre avant la mineure (5.3)
    assert out.index("CVE-2021-9999") < out.index("CVE-2021-0001")
    assert "9.8" in out and "RCE critique" in out
    assert _formater_cve("rien", {"vulnerabilities": []}, 8).startswith("Aucune CVE")


def test_extraire_liens_local():
    src = tempfile.mkdtemp()
    with open(os.path.join(src, "rapport.pdf"), "w") as f:
        f.write("%PDF-1.4 faux")
    with open(os.path.join(src, "index.html"), "w", encoding="utf-8") as f:
        f.write('<a href="rapport.pdf">rapport</a> '
                '<a href="/page2.html">page2</a> '
                '<a href="https://exemple.org/externe">ext</a>')
    httpd, port = _serveur(src)
    try:
        _, table = construire(BaseConnaissances(charger()["base_connaissances"]), _cfg_genereux())
        out = _reessayer(lambda: table["extraire_liens"]["fn"](url=f"http://127.0.0.1:{port}/"),
                         lambda o: "rapport.pdf" in o)
        assert "rapport.pdf" in out          # document detecte
        assert "Documents" in out
        assert "page2.html" in out           # lien relatif resolu
        assert "exemple.org/externe" in out  # lien externe liste
    finally:
        httpd.shutdown()


def test_telecharger_fichier_local():
    src = tempfile.mkdtemp()
    with open(os.path.join(src, "secret.txt"), "w") as f:
        f.write("CONTENU-TELECHARGE-42")
    httpd, port = _serveur(src)
    dl = tempfile.mkdtemp()
    try:
        cfg = _cfg_genereux()
        cfg["dossier_telechargements"] = dl
        _, table = construire(BaseConnaissances(cfg["base_connaissances"]), cfg)
        out = _reessayer(
            lambda: table["telecharger_fichier"]["fn"](url=f"http://127.0.0.1:{port}/secret.txt"),
            lambda o: "Telecharge" in o)
        assert "Telecharge" in out
        p = os.path.join(dl, "secret.txt")
        assert os.path.isfile(p)
        with open(p, encoding="utf-8") as f:
            assert f.read() == "CONTENU-TELECHARGE-42"
        # anti-evasion : un nom avec ../ ne doit pas sortir du dossier
        table["telecharger_fichier"]["fn"](
            url=f"http://127.0.0.1:{port}/secret.txt", nom="../evade.txt")
        assert not os.path.exists(os.path.join(os.path.dirname(dl), "evade.txt"))
    finally:
        httpd.shutdown()


def test_agent_ignore_argument_inconnu():
    """Un parametre superflu invente par le modele ne doit pas casser l'appel d'outil."""
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)

    class FauxClient:
        def __init__(self):
            self.i = 0
        def chat(self, messages, **k):
            self.i += 1
            if self.i == 1:
                # 'hashes' n'existe pas sur chercher_procedure -> doit etre ignore
                return ('{"outil":"chercher_procedure","arguments":'
                        '{"question":"entropie","hashes":["sha256"]}}')
            assert any("Resultat de chercher_procedure" in m["content"] for m in messages)
            assert not any("Arguments invalides" in m["content"] for m in messages)
            return '{"reponse_finale":"ok"}'

    agent = Agent(FauxClient(), table, cfg)
    assert agent.repondre("c'est quoi l'entropie")["reponse"] == "ok"


def test_extraire_ioc():
    texte = ("Contact evil@mechant.com depuis 203.0.113.9 et 999.1.2.3 (invalide).\n"
             "C2 : hxxps://bad-domain[.]net/payload et http://exemple.org/x\n"
             "hash md5 d41d8cd98f00b204e9800998ecf8427e ; "
             "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
             "vuln CVE-2021-44228 ; fichier settings.py a ignorer")
    r = _ioc(texte)
    assert "203.0.113.9" in r["IPv4"] and "999.1.2.3" not in r.get("IPv4", [])
    assert "evil@mechant.com" in r["Email"]
    assert "bad-domain.net" in r["Domaine"]          # defang restaure
    assert "settings.py" not in r.get("Domaine", [])  # fausse TLD ecartee
    assert any(h == "d41d8cd98f00b204e9800998ecf8427e" for h in r["MD5"])
    assert r["SHA256"] and "CVE-2021-44228" in r["CVE"]
    assert any("exemple.org" in u for u in r["URL"])


def test_empreintes_fichier():
    import hashlib
    import tempfile
    d = tempfile.mkdtemp()
    p = os.path.join(d, "bin.dat")
    data = b"HARNAI empreinte test 123"
    with open(p, "wb") as f:
        f.write(data)
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    out = table["empreintes_fichier"]["fn"](chemin=p)
    assert hashlib.sha256(data).hexdigest() in out
    assert hashlib.md5(data).hexdigest() in out
    assert "introuvable" in table["empreintes_fichier"]["fn"](chemin=p + "_absent").lower()


def test_detecter_secrets():
    import tempfile
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "conf.py"), "w", encoding="utf-8") as f:
        f.write("AWS_KEY = 'AKIAIOSFODNN7EXAMPLE'\n")
        f.write("password = SuperSecret123\n")
        f.write("-----BEGIN RSA PRIVATE KEY-----\n")
    with open(os.path.join(d, "propre.txt"), "w", encoding="utf-8") as f:
        f.write("rien de sensible ici\n")
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    out = table["detecter_secrets"]["fn"](chemin=d)
    assert "AWS access key" in out
    assert "Affectation sensible" in out
    assert "Cle privee" in out
    # les secrets ne doivent jamais apparaitre en clair
    assert "AKIAIOSFODNN7EXAMPLE" not in out
    assert "SuperSecret123" not in out


def test_parser_chemins():
    assert _parser_chemins("admin, login\nrobots.txt") == ["admin", "login", "robots.txt"]
    assert _parser_chemins(" , ,a") == ["a"]


def test_enum_repertoires_local():
    """Sert un dossier reel et verifie que l'enumeration trouve les chemins existants."""
    d = tempfile.mkdtemp()
    with open(os.path.join(d, "index.html"), "w") as f:
        f.write("home")
    with open(os.path.join(d, "robots.txt"), "w") as f:
        f.write("User-agent: *")
    os.mkdir(os.path.join(d, "admin"))
    with open(os.path.join(d, "admin", "index.html"), "w") as f:
        f.write("admin")
    httpd, port = _serveur(d)
    try:
        _, table = construire(BaseConnaissances(charger()["base_connaissances"]), _cfg_genereux())
        out = _reessayer(
            lambda: table["enum_repertoires"]["fn"](
                url=f"http://127.0.0.1:{port}", chemins="robots.txt,admin,nexistepas_xyz123"),
            lambda o: "robots.txt" in o and "admin" in o)
        assert "robots.txt" in out          # 200
        assert "admin" in out               # 301 (redir vers admin/)
        assert "nexistepas_xyz123" not in out  # 404 -> non liste
    finally:
        httpd.shutdown()


def test_lire_fichier_et_lister_dossier():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    ici = os.path.dirname(os.path.abspath(__file__))
    moi = os.path.join(ici, "test_horsligne.py")
    assert "def test_lire_fichier" in table["lire_fichier"]["fn"](chemin=moi)
    assert "test_horsligne.py" in table["lister_dossier"]["fn"](chemin=ici)


def _agent_memoire(cfg, table):
    class FauxClient:
        def __init__(self):
            self.vus = []
        def chat(self, messages, **k):
            self.vus.append([m["content"] for m in messages])
            return '{"reponse_finale":"reponse-%d"}' % len(self.vus)
    fc = FauxClient()
    return fc, Agent(fc, table, cfg)


def test_memoire_reinjecte_historique():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    fc, agent = _agent_memoire(cfg, table)
    agent.repondre("premiere question")
    agent.repondre("deuxieme question")
    dernier = fc.vus[-1]  # messages vus au 2e appel
    assert any("premiere question" in c for c in dernier)   # question precedente
    assert any(c == "reponse-1" for c in dernier)           # reponse precedente
    assert len(agent.historique) == 4                       # 2 echanges memorises


def test_memoire_reinitialiser():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    fc, agent = _agent_memoire(cfg, table)
    agent.repondre("q1")
    agent.reinitialiser()
    assert agent.historique == []
    agent.repondre("q2")
    assert not any("q1" in c for c in fc.vus[-1])            # q1 oubliee


def test_memoire_plafonnee():
    cfg = charger()
    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    fc, agent = _agent_memoire(cfg, table)
    agent.memoire_max = 2  # ne garde qu'un echange
    for i in range(3):
        agent.repondre(f"question {i}")
    assert len(agent.historique) == 2


def test_llm_reessai_sur_transitoire():
    """Un 500 'apply-template / dial tcp' (modele en chargement) est reessaye."""
    c = ClientOllama("http://x", "m", reessais=3, reessai_pause=0)
    n = {"v": 0}

    def faux(route, charge, timeout):
        n["v"] += 1
        if n["v"] < 3:
            raise ErreurOllama("HTTP 500 sur /api/chat : apply-template error: dial tcp ...")
        return {"message": {"content": "ok"}}

    c._poster = faux
    assert c.chat([{"role": "user", "content": "hi"}]) == "ok"
    assert n["v"] == 3  # 2 echecs + 1 succes


def test_llm_pas_de_reessai_sur_erreur_definitive():
    """Une erreur non transitoire (404) n'est pas reessayee."""
    c = ClientOllama("http://x", "m", reessais=3, reessai_pause=0)
    n = {"v": 0}

    def faux(route, charge, timeout):
        n["v"] += 1
        raise ErreurOllama("HTTP 404 sur /api/chat : not found")

    c._poster = faux
    try:
        c.chat([{"role": "user", "content": "hi"}])
        assert False, "devait lever"
    except ErreurOllama:
        pass
    assert n["v"] == 1


def test_llm_keep_alive_et_json():
    c = ClientOllama("http://x", "m", keep_alive="30m")
    cap = {}

    def faux(route, charge, timeout):
        cap.update(charge)
        return {"message": {"content": "ok"}}

    c._poster = faux
    c.chat([{"role": "user", "content": "hi"}], json_mode=True)
    assert cap["keep_alive"] == "30m"
    assert cap["format"] == "json"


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
