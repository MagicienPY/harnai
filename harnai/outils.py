"""Les outils de l'agent.

Chaque outil = une fonction + une description (schema) injectee dans le prompt.
Les outils en lecture seule s'executent sans confirmation. L'outil d'ecriture
('rediger_rapport') est marque 'confirmation': True -> l'agent demande l'accord
humain avant de l'executer.
"""
import datetime as _dt
import hashlib
import html as _html
import json
import os
import re
import shlex
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from html.parser import HTMLParser


class BoiteAOutils:
    def __init__(self, base, cfg):
        self.base = base
        self.cfg = cfg
        self.dossier_journaux = cfg["dossier_journaux"]
        self.dossier_rapports = cfg["dossier_rapports"]
        self.web_timeout = cfg.get("web_timeout", 12)
        self.cmd_timeout = cfg.get("cmd_timeout", 30)
        self.net_timeout = cfg.get("net_timeout", 6)
        self.http_timeout = cfg.get("http_timeout", 12)
        self.scan_timeout = cfg.get("scan_timeout", 0.6)
        self.scan_max_ports = cfg.get("scan_max_ports", 400)
        self.lecture_max = cfg.get("lecture_max_octets", 20000)
        self.nmap_timeout = cfg.get("nmap_timeout", 180)
        self.dirb_timeout = cfg.get("dirb_timeout", 5)
        self.dirb_max = cfg.get("dirb_max", 200)
        self.dirb_workers = cfg.get("dirb_workers", 8)
        self.cve_timeout = cfg.get("cve_timeout", 15)
        self.cve_max = cfg.get("cve_max", 8)
        self.dl_timeout = cfg.get("dl_timeout", 30)
        self.dl_max = cfg.get("dl_max_octets", 50_000_000)
        self.hash_max = cfg.get("hash_max_octets", 500_000_000)
        self.dossier_telechargements = cfg.get(
            "dossier_telechargements", os.path.join(os.path.dirname(self.dossier_rapports), "telechargements"))
        self._nmap = _trouver_nmap()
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

    def resoudre_dns(self, hote):
        """Resolution DNS d'un hote : adresses IP (A/AAAA) et nom canonique."""
        hote = hote.strip().replace("http://", "").replace("https://", "").split("/")[0]
        try:
            nom, alias, ips = socket.gethostbyname_ex(hote)
        except Exception as e:  # noqa: BLE001
            return f"Resolution impossible pour '{hote}' : {e}"
        lignes = [f"hote={hote}", f"canonique={nom}"]
        if alias:
            lignes.append("alias=" + ", ".join(alias))
        lignes.append("IPv4=" + ", ".join(ips))
        try:
            v6 = sorted({i[4][0] for i in socket.getaddrinfo(hote, None, socket.AF_INET6)})
            if v6:
                lignes.append("IPv6=" + ", ".join(v6))
        except OSError:
            pass
        return "\n".join(lignes)

    def whois_domaine(self, domaine):
        """Interrogation WHOIS (port 43) d'un domaine ou d'une IP, via le serveur referent."""
        domaine = domaine.strip().replace("http://", "").replace("https://", "").split("/")[0]

        def _q(serveur, requete):
            with socket.create_connection((serveur, 43), timeout=self.net_timeout) as s:
                s.sendall((requete + "\r\n").encode())
                morceaux = []
                while True:
                    b = s.recv(4096)
                    if not b:
                        break
                    morceaux.append(b)
            return b"".join(morceaux).decode("utf-8", "replace")

        try:
            ref = _q("whois.iana.org", domaine)
        except Exception as e:  # noqa: BLE001
            return f"WHOIS indisponible ({e})."
        sortie = ref
        m = re.search(r"refer:\s*(\S+)", ref)
        if m:
            try:
                sortie = _q(m.group(1), domaine)
            except Exception:  # noqa: BLE001
                pass
        return sortie.strip()[:3500] or "(reponse WHOIS vide)"

    def entetes_http(self, url):
        """Recupere le code de statut et les en-tetes HTTP(S) d'une URL (reconnaissance)."""
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        req = urllib.request.Request(url, method="GET",
                                     headers={"User-Agent": "Mozilla/5.0 (compatible; HARNAI/1.0)"})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # recon : on ne bloque pas sur un certif invalide
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout, context=ctx) as r:
                statut = r.status
                entetes = r.getheaders()
        except urllib.error.HTTPError as e:
            statut = e.code
            entetes = list(e.headers.items())
        except Exception as e:  # noqa: BLE001
            return f"Requete impossible vers {url} : {e}"
        interessants = ("Server", "X-Powered-By", "Content-Type", "Location",
                        "Set-Cookie", "Strict-Transport-Security", "Content-Security-Policy",
                        "X-Frame-Options", "X-Content-Type-Options")
        lignes = [f"URL={url}", f"statut={statut}"]
        for k, v in entetes:
            marque = " *" if k in interessants else ""
            lignes.append(f"{k}: {v}{marque}")
        return "\n".join(lignes)

    def telecharger_fichier(self, url, nom=None):
        """Recupere un fichier depuis une URL vers bac/telechargements (confine, plafonne, non execute)."""
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        cible = nom or os.path.basename(urllib.parse.urlparse(url).path) or "download"
        cible = re.sub(r"[^A-Za-z0-9._-]", "_", cible)[:128] or "download"
        os.makedirs(self.dossier_telechargements, exist_ok=True)
        plein = self._resoudre_sous(self.dossier_telechargements, cible)
        if plein is None:
            return f"Nom de fichier refuse : '{nom}'."
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0 (compatible; HARNAI/1.0)"})
        total = 0
        try:
            with urllib.request.urlopen(req, timeout=self.dl_timeout, context=ctx) as r:
                ctype = r.headers.get("Content-Type", "?")
                with open(plein, "wb") as f:
                    while True:
                        bloc = r.read(65536)
                        if not bloc:
                            break
                        total += len(bloc)
                        if total > self.dl_max:
                            f.close()
                            os.remove(plein)
                            return (f"Abandon : fichier superieur a la limite "
                                    f"({self.dl_max} octets).")
                        f.write(bloc)
        except urllib.error.HTTPError as e:
            return f"HTTP {e.code} sur {url}."
        except Exception as e:  # noqa: BLE001
            if os.path.exists(plein) and total == 0:
                try:
                    os.remove(plein)
                except OSError:
                    pass
            return f"Telechargement impossible : {e}"
        return (f"Telecharge : {plein} ({total} octets, type {ctype}). "
                "Fichier NON execute (contenu non fiable).")

    def requete_http(self, url):
        """GET d'une URL : renvoie le statut et un extrait du corps (test d'application web)."""
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; HARNAI/1.0)"})
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout, context=ctx) as r:
                statut = r.status
                corps = r.read(self.lecture_max).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            statut = e.code
            corps = e.read(self.lecture_max).decode("utf-8", "replace")
        except Exception as e:  # noqa: BLE001
            return f"Requete impossible vers {url} : {e}"
        return f"statut={statut}\n{corps.strip()}"

    def scan_ports(self, hote, ports=None):
        """Scan TCP connect des ports d'un hote (utile sur localhost / cible autorisee)."""
        hote = hote.strip().replace("http://", "").replace("https://", "").split("/")[0]
        communs = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
                   1433, 1521, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000, 8080,
                   8443, 9000, 9200, 27017]
        if ports:
            liste = _parser_ports(ports)
        else:
            liste = communs
        liste = liste[:self.scan_max_ports]
        try:
            ip = socket.gethostbyname(hote)
        except Exception as e:  # noqa: BLE001
            return f"Hote '{hote}' non resolu : {e}"
        ouverts = []
        for p in liste:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(self.scan_timeout)
            try:
                if s.connect_ex((ip, p)) == 0:
                    svc = _SERVICES.get(p, "?")
                    ouverts.append(f"{p}/tcp ({svc})")
            except OSError:
                pass
            finally:
                s.close()
        tete = f"{hote} ({ip}) — {len(liste)} ports testes"
        if not ouverts:
            return tete + "\nAucun port ouvert detecte."
        return tete + "\nPorts ouverts :\n- " + "\n- ".join(ouverts)

    def nmap_scan(self, cible, options="-T4 -F"):
        """Scan nmap de la cible. Defaut '-T4 -F' (rapide). Options libres ; pour un hote
        distant, preferer '--top-ports 1000' plutot que '-p 1-65535' (sinon tres lent)."""
        exe = self._nmap or _trouver_nmap()
        if not exe:
            return ("nmap n'est pas installe. Installez-le (ex: winget install Insecure.Nmap) "
                    "puis relancez. En attendant, l'outil scan_ports fait un scan TCP de base.")
        self._nmap = exe
        try:
            opts = shlex.split(options or "")
        except ValueError:
            opts = (options or "").split()
        # Accelerateurs/garde-fous : timing rapide + nmap s'arrete AVANT notre kill
        # (--host-timeout) pour renvoyer des resultats PARTIELS au lieu de rien.
        if not any(o.startswith("-T") for o in opts):
            opts = ["-T4"] + opts
        if not any(o.startswith("--max-retries") for o in opts):
            opts += ["--max-retries", "2"]
        if not any(o.startswith("--host-timeout") for o in opts):
            opts += ["--host-timeout", f"{max(self.nmap_timeout - 15, 30)}s"]
        args = [exe] + opts + [cible.strip()]
        try:
            p = subprocess.run(args, capture_output=True, text=True,
                               timeout=self.nmap_timeout, encoding="utf-8", errors="replace")
        except subprocess.TimeoutExpired:
            return (f"nmap interrompu ({self.nmap_timeout}s). Pour un hote distant, relance "
                    "avec '--top-ports 1000' ou '-F' (les 65535 ports sont trop longs a distance).")
        except Exception as e:  # noqa: BLE001
            return f"Echec de nmap : {e}"
        sortie = (p.stdout or "").strip() or (p.stderr or "").strip() or "(aucune sortie)"
        if len(sortie) > 5000:
            sortie = sortie[:5000] + "\n... [tronque]"
        return sortie

    def indexer_document(self, chemin):
        """Ajoute un fichier ou dossier (txt/md/pdf/docx...) a la base de connaissances RAG."""
        from .ingest import ingerer
        if not os.path.exists(chemin):
            return f"Chemin introuvable : {chemin}"
        r = ingerer(chemin, self.base.chemin)
        n = len(r["ajoutes"])
        if n:
            self.base.ajouter_chunks(r["ajoutes"])  # cherchable immediatement
        msg = f"{n} chunk(s) ajoute(s) a la base et indexe(s)."
        if r["deja_presents"]:
            msg += f" {r['deja_presents']} deja presents (ignores)."
        if r["formats_manquants"]:
            msg += (f" Formats non lus faute de dependance : "
                    f"{', '.join(r['formats_manquants'])}.")
        return msg

    def rechercher_cve(self, produit, version=None):
        """Cherche les CVE connues d'un produit/version dans la base NVD (NIST), triees par gravite."""
        terme = produit.strip() if not version else f"{produit.strip()} {str(version).strip()}"
        params = urllib.parse.urlencode({"keywordSearch": terme,
                                         "resultsPerPage": max(self.cve_max, 1)})
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + params
        req = urllib.request.Request(url, headers={"User-Agent": "HARNAI/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.cve_timeout) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                return "NVD limite les requetes (reessayez dans ~30s, ou ajoutez une cle API)."
            return f"NVD : HTTP {e.code}."
        except Exception as e:  # noqa: BLE001
            return f"Recherche CVE indisponible ({e})."
        return _formater_cve(terme, data, self.cve_max)

    def extraire_liens(self, url):
        """Recupere une page web et liste ses liens, en isolant les documents (pdf, docx, zip...)."""
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        req = urllib.request.Request(
            url, headers={"User-Agent": "Mozilla/5.0 (compatible; HARNAI/1.0)"})
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout, context=ctx) as r:
                page = r.read(self.lecture_max * 5).decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return f"HTTP {e.code} sur {url}."
        except Exception as e:  # noqa: BLE001
            return f"Requete impossible vers {url} : {e}"

        parseur = _ExtracteurLiens()
        try:
            parseur.feed(page)
        except Exception:  # noqa: BLE001 - HTML malforme
            pass

        vus, docs, autres = set(), [], []
        for lien in parseur.liens:
            absolu = urllib.parse.urljoin(url, lien)
            if not absolu.startswith(("http://", "https://")) or absolu in vus:
                continue
            vus.add(absolu)
            chemin = urllib.parse.urlparse(absolu).path.lower()
            (docs if any(chemin.endswith(e) for e in _EXT_DOCS) else autres).append(absolu)

        if not docs and not autres:
            return f"Aucun lien trouve sur {url}."
        lignes = [f"{url} : {len(docs)} document(s), {len(autres)} autre(s) lien(s)"]
        if docs:
            lignes.append("Documents :")
            lignes += [f"  {d}" for d in docs[:60]]
        if autres:
            lignes.append("Autres liens :")
            lignes += [f"  {a}" for a in autres[:40]]
        return "\n".join(lignes)

    def enum_repertoires(self, url, chemins=None):
        """Enumere des chemins web (dirbusting) sur une cible autorisee. Remonte ceux qui existent."""
        base = url if url.startswith(("http://", "https://")) else "http://" + url
        base = base.rstrip("/")
        liste = _parser_chemins(chemins) if chemins else list(_WORDLIST)
        liste = liste[:self.dirb_max]

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(_SansRedirection,
                                             urllib.request.HTTPSHandler(context=ctx))

        def _statut(chemin):
            cible = base + "/" + chemin.lstrip("/")
            req = urllib.request.Request(
                cible, method="GET",
                headers={"User-Agent": "Mozilla/5.0 (compatible; HARNAI/1.0)"})
            try:
                with opener.open(req, timeout=self.dirb_timeout) as r:
                    return chemin, r.status
            except urllib.error.HTTPError as e:
                return chemin, e.code
            except Exception:  # noqa: BLE001
                return chemin, None

        trouves = []
        with ThreadPoolExecutor(max_workers=self.dirb_workers) as ex:
            for chemin, code in ex.map(_statut, liste):
                if code and code != 404:
                    trouves.append((code, chemin))

        if not trouves:
            return (f"{base} : aucun chemin interessant parmi {len(liste)} testes "
                    "(tout en 404 ou injoignable).")
        trouves.sort(key=lambda x: (x[0], x[1]))
        lignes = [f"{base} : {len(trouves)} chemin(s) sur {len(liste)} testes"]
        for code, chemin in trouves:
            note = _CODES.get(code, "")
            lignes.append(f"  {code} {note}  /{chemin.lstrip('/')}")
        return "\n".join(lignes)

    def detecter_secrets(self, chemin):
        """Scanne un fichier/dossier local a la recherche de secrets exposes (apercu masque)."""
        if not os.path.exists(chemin):
            return f"Chemin introuvable : {chemin}"
        if os.path.isfile(chemin):
            fichiers = [chemin]
            racine_rel = os.path.dirname(chemin)
        else:
            fichiers = []
            for rac, dirs, fics in os.walk(chemin):
                dirs[:] = [d for d in dirs if d not in _IGNORE_DIRS]
                for f in fics:
                    fichiers.append(os.path.join(rac, f))
            racine_rel = chemin

        trouvailles = []
        scannes = 0
        for fic in fichiers:
            if len(trouvailles) >= 100:
                break
            try:
                if os.path.getsize(fic) > 2_000_000:
                    continue
                with open(fic, encoding="utf-8", errors="replace") as fh:
                    contenu = fh.read()
            except OSError:
                continue
            if contenu.count("\x00") > 3:  # binaire probable
                continue
            scannes += 1
            rel = os.path.relpath(fic, racine_rel) if racine_rel else os.path.basename(fic)
            for i, ligne in enumerate(contenu.splitlines(), 1):
                for nom, rx, grp in _MOTIFS_SECRETS:
                    m = rx.search(ligne)
                    if m:
                        secret = m.group(grp) if grp else m.group(0)
                        trouvailles.append((rel, i, nom, _masquer(secret)))
                        break  # une alerte par ligne suffit
                if len(trouvailles) >= 100:
                    break

        if not trouvailles:
            return f"Aucun secret detecte ({scannes} fichier(s) scanne(s))."
        lignes = [f"{len(trouvailles)} secret(s) potentiel(s) sur {scannes} fichier(s) :"]
        for rel, i, nom, apercu in trouvailles:
            lignes.append(f"  {rel}:{i}  [{nom}]  {apercu}")
        return "\n".join(lignes)

    def extraire_ioc(self, source):
        """Extrait les IOC (IP, domaines, URLs, emails, hashes, CVE) d'un texte ou d'un fichier."""
        texte = source or ""
        if os.path.isfile(source):
            try:
                if os.path.getsize(source) > 2_000_000:
                    return "Fichier trop volumineux (> 2 Mo)."
                with open(source, encoding="utf-8", errors="replace") as f:
                    texte = f.read()
            except OSError as e:
                return f"Lecture impossible : {e}"
        groupes = _ioc(texte)
        if not groupes:
            return "Aucun IOC detecte."
        ordre = ["IPv4", "Domaine", "URL", "Email", "MD5", "SHA1", "SHA256", "CVE"]
        lignes = []
        for k in ordre:
            vals = groupes.get(k)
            if vals:
                lignes.append(f"{k} ({len(vals)}) :")
                lignes += [f"  {v}" for v in vals[:50]]
        return "\n".join(lignes)

    def empreintes_fichier(self, chemin):
        """Calcule md5/sha1/sha256 d'un fichier local (forensic, comparaison d'IOC)."""
        if not os.path.isfile(chemin):
            return f"Fichier introuvable : {chemin}"
        taille = os.path.getsize(chemin)
        if taille > self.hash_max:
            return f"Fichier trop volumineux pour le hachage (> {self.hash_max} octets)."
        h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
        try:
            with open(chemin, "rb") as f:
                for bloc in iter(lambda: f.read(1 << 20), b""):
                    for algo in h.values():
                        algo.update(bloc)
        except OSError as e:
            return f"Lecture impossible : {e}"
        return (f"{os.path.basename(chemin)} ({taille} octets)\n"
                f"MD5    {h['md5'].hexdigest()}\n"
                f"SHA1   {h['sha1'].hexdigest()}\n"
                f"SHA256 {h['sha256'].hexdigest()}")

    def lire_fichier(self, chemin):
        """Lit un fichier texte local (configs, sources, preuves) en lecture seule."""
        try:
            if os.path.getsize(chemin) > 2_000_000:
                return f"Fichier trop volumineux (> 2 Mo) : {chemin}"
            with open(chemin, encoding="utf-8", errors="replace") as f:
                data = f.read(self.lecture_max)
        except Exception as e:  # noqa: BLE001
            return f"Lecture impossible : {e}"
        return data if data.strip() else "(fichier vide)"

    def lister_dossier(self, chemin="."):
        """Liste le contenu d'un dossier local (nom, taille, type)."""
        try:
            entrees = sorted(os.scandir(chemin), key=lambda e: e.name)
        except Exception as e:  # noqa: BLE001
            return f"Acces impossible : {e}"
        lignes = []
        for e in entrees[:300]:
            try:
                t = "DIR " if e.is_dir() else f"{e.stat().st_size:>10}"
            except OSError:
                t = "   ?   "
            lignes.append(f"{t}  {e.name}")
        return f"{chemin} ({len(entrees)} entrees)\n" + "\n".join(lignes)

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


_FAUX_TLD = {"py", "html", "htm", "txt", "pdf", "md", "json", "xml", "log", "csv",
             "js", "css", "png", "jpg", "jpeg", "gif", "svg", "sql", "bak", "cfg",
             "ini", "conf", "yml", "yaml", "sh", "bat", "ps1", "exe", "dll", "zip",
             "gz", "tar", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "db", "sqlite",
             "php", "asp", "aspx", "jsp", "class", "jar"}

_RX_IOC = {
    "URL": re.compile(r"https?://[^\s\"'<>)\]]+", re.I),
    "Email": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    "IPv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "SHA256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "SHA1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "MD5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "CVE": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I),
    "Domaine": re.compile(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"),
}


def _refang(t):
    """Restaure les IOC 'defanged' : hxxp -> http, [.] -> ., [:] -> :."""
    t = t.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[dot]", ".")
    t = t.replace("[:]", ":").replace("[://]", "://")
    t = re.sub(r"h[xX][xX]p(s?)", r"http\1", t)
    return t


def _dedup(seq):
    vus, out = set(), []
    for x in seq:
        c = x.lower()
        if c not in vus:
            vus.add(c)
            out.append(x)
    return out


def _ioc(texte):
    """Extrait les IOC d'un texte -> dict {type: [valeurs]} (dedup, sans vides)."""
    t = _refang(texte or "")
    res = {k: _dedup(rx.findall(t)) for k, rx in _RX_IOC.items()}
    res["IPv4"] = [ip for ip in res["IPv4"]
                   if all(p.isdigit() and 0 <= int(p) <= 255 for p in ip.split("."))]
    doms = []
    for d in res["Domaine"]:
        if _RX_IOC["IPv4"].fullmatch(d):
            continue
        if d.rsplit(".", 1)[-1].lower() in _FAUX_TLD:
            continue  # ex: settings.py, rapport.pdf
        doms.append(d)
    res["Domaine"] = doms
    return {k: v for k, v in res.items() if v}


_IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".idea",
                ".mypy_cache", "dist", "build", ".pytest_cache"}

# (nom, regex, groupe a masquer ou None pour tout le match)
_MOTIFS_SECRETS = [
    ("Cle privee", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"), None),
    ("AWS access key", re.compile(r"AKIA[0-9A-Z]{16}"), None),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"), None),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}"), None),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z_\-]{35}"), None),
    ("Stripe key", re.compile(r"sk_live_[0-9A-Za-z]{10,}"), None),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), None),
    ("Affectation sensible", re.compile(
        r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|token)"
        r"\s*[:=]\s*['\"]?([^'\"\s]{6,})"), 1),
]


def _masquer(secret):
    s = secret.strip().strip("'\"")
    if len(s) <= 6:
        return (s[:1] or "?") + "***"
    return f"{s[:3]}***({len(s)} car.)"


def _gravite_depuis_score(score):
    if score is None:
        return ""
    if score >= 9.0:
        return "CRITIQUE"
    if score >= 7.0:
        return "ELEVE"
    if score >= 4.0:
        return "MOYEN"
    return "FAIBLE"


def _cvss(metrics):
    """Extrait (score, severite) d'un bloc metrics NVD (v3.1 > v3.0 > v2)."""
    for cle in ("cvssMetricV31", "cvssMetricV30"):
        arr = metrics.get(cle)
        if arr:
            d = arr[0].get("cvssData", {})
            return d.get("baseScore"), d.get("baseSeverity", "") or _gravite_depuis_score(d.get("baseScore"))
    arr = metrics.get("cvssMetricV2")
    if arr:
        d = arr[0].get("cvssData", {})
        sc = d.get("baseScore")
        return sc, arr[0].get("baseSeverity", "") or _gravite_depuis_score(sc)
    return None, ""


def _formater_cve(terme, data, maxn):
    """Met en forme une reponse NVD (triee par score CVSS decroissant)."""
    vulns = data.get("vulnerabilities", [])
    if not vulns:
        return f"Aucune CVE trouvee pour '{terme}'."
    parsed = []
    for v in vulns:
        cve = v.get("cve", {})
        cid = cve.get("id", "?")
        desc = ""
        for dd in cve.get("descriptions", []):
            if dd.get("lang") == "en":
                desc = dd.get("value", "")
                break
        score, sev = _cvss(cve.get("metrics", {}))
        parsed.append((score, cid, sev, desc, (cve.get("published", "") or "")[:10]))
    parsed.sort(key=lambda x: (x[0] if x[0] is not None else -1.0), reverse=True)
    lignes = [f"{len(parsed)} CVE pour '{terme}' (triees par gravite) :"]
    for score, cid, sev, desc, pub in parsed[:maxn]:
        g = f"CVSS {score} {sev}".strip() if score is not None else "CVSS n/a"
        lignes.append(f"- {cid} [{g}] {pub}\n  {desc[:220]}")
    return "\n".join(lignes)


_EXT_DOCS = (".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv", ".ppt", ".pptx",
             ".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".sql", ".bak", ".db",
             ".sqlite", ".conf", ".cfg", ".ini", ".env", ".log", ".json", ".xml",
             ".txt", ".yml", ".yaml", ".key", ".pem", ".p12", ".pfx")


class _ExtracteurLiens(HTMLParser):
    """Collecte les href/src/action d'une page HTML."""
    def __init__(self):
        super().__init__()
        self.liens = []

    def handle_starttag(self, tag, attrs):
        d = dict(attrs)
        for a in ("href", "src", "action"):
            if d.get(a):
                self.liens.append(d[a])


class _SansRedirection(urllib.request.HTTPRedirectHandler):
    """Ne suit pas les redirections : on veut voir les 301/302 (indice d'existence)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_CODES = {200: "(OK)", 201: "(cree)", 204: "(vide)", 301: "(redir)", 302: "(redir)",
          307: "(redir)", 401: "(auth)", 403: "(interdit)", 500: "(erreur)"}

# Liste de chemins courants pour l'enumeration web (dirbusting).
_WORDLIST = [
    "admin", "administrator", "login", "logout", "dashboard", "panel", "cpanel",
    "wp-admin", "wp-login.php", "phpmyadmin", "api", "api/v1", "graphql", "swagger",
    "swagger-ui", "openapi.json", "robots.txt", "sitemap.xml", ".well-known/",
    "backup", "backups", "bak", "old", "test", "dev", "staging", "tmp", "temp",
    "uploads", "files", "download", "downloads", "images", "img", "assets", "static",
    "config", "config.php", "configuration", "settings", ".env", ".git/", ".git/config",
    ".svn/", ".htaccess", "web.config", "server-status", "status", "health", "metrics",
    "debug", "console", "shell", "cmd", "info.php", "phpinfo.php", "db", "database",
    "sql", "install", "setup", "readme", "README.md", "CHANGELOG.md", "license",
    "user", "users", "account", "accounts", "register", "signup", "password",
    "private", "secret", "secrets", "internal", "hidden", "data", "logs", "log",
]


def _parser_chemins(spec):
    """Transforme 'a, b\\nc' en liste de chemins propres."""
    brut = re.split(r"[,\n]", str(spec))
    return [p.strip() for p in brut if p.strip()]


def _trouver_nmap():
    """Chemin de l'executable nmap, ou None (PATH puis emplacements Windows usuels)."""
    exe = shutil.which("nmap")
    if exe:
        return exe
    for p in (r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"):
        if os.path.exists(p):
            return p
    return None


_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
    445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    3000: "node/dev", 3306: "mysql", 3389: "rdp", 5000: "dev/flask", 5432: "postgres",
    5900: "vnc", 6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
    9000: "http-alt", 9200: "elastic", 27017: "mongodb",
}


def _parser_ports(spec):
    """'80,443,8000-8010' -> liste d'entiers (dedupliquee, bornee a 65535)."""
    ports = []
    for bloc in str(spec).replace(" ", "").split(","):
        if not bloc:
            continue
        if "-" in bloc:
            try:
                a, b = bloc.split("-", 1)
                ports.extend(range(int(a), int(b) + 1))
            except ValueError:
                continue
        elif bloc.isdigit():
            ports.append(int(bloc))
    vus, uniques = set(), []
    for p in ports:
        if 0 < p <= 65535 and p not in vus:
            vus.add(p)
            uniques.append(p)
    return uniques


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
        "nom": "resoudre_dns",
        "description": "Resolution DNS d'un hote (adresses IPv4/IPv6, nom canonique). Reconnaissance.",
        "parametres": {"hote": "nom d'hote ou domaine, ex: 'localhost' ou 'exemple.com'"},
        "confirmation": False,
    },
    {
        "nom": "whois_domaine",
        "description": "Interrogation WHOIS d'un domaine ou d'une IP (proprietaire, dates, serveurs).",
        "parametres": {"domaine": "domaine ou adresse IP"},
        "confirmation": False,
    },
    {
        "nom": "entetes_http",
        "description": "Recupere le code de statut et les en-tetes HTTP(S) d'une URL (fingerprint serveur, cookies, en-tetes de securite).",
        "parametres": {"url": "URL ou hote, ex: 'http://localhost:8080'"},
        "confirmation": False,
    },
    {
        "nom": "telecharger_fichier",
        "description": "Recupere un fichier depuis une URL (ex: config, backup, robots.txt expose) vers le dossier des telechargements. Confine et plafonne ; le fichier n'est jamais execute.",
        "parametres": {"url": "URL du fichier a recuperer", "nom": "optionnel, nom de sauvegarde"},
        "confirmation": False,
    },
    {
        "nom": "requete_http",
        "description": "GET d'une URL : statut + extrait du corps (inspection d'une application web).",
        "parametres": {"url": "URL a recuperer"},
        "confirmation": False,
    },
    {
        "nom": "scan_ports",
        "description": "Scan TCP connect des ports d'un hote (ports communs par defaut). Utile sur localhost ou une cible autorisee.",
        "parametres": {"hote": "hote a scanner", "ports": "optionnel, ex: '80,443,8000-8100'"},
        "confirmation": False,
    },
    {
        "nom": "nmap_scan",
        "description": "Scan nmap d'une cible (ports/services/versions). Defaut rapide '-T4 -F'. Pour un hote DISTANT, utiliser '-sV --top-ports 1000' (ne PAS faire '-p 1-65535' a distance : trop lent). Cible autorisee uniquement.",
        "parametres": {"cible": "hote ou IP", "options": "optionnel, arguments nmap"},
        "confirmation": False,
    },
    {
        "nom": "indexer_document",
        "description": "Ajoute un fichier ou dossier (txt, md, pdf, docx...) a la base de connaissances RAG ; les contenus deviennent cherchables via chercher_procedure.",
        "parametres": {"chemin": "chemin d'un fichier ou d'un dossier a indexer"},
        "confirmation": False,
    },
    {
        "nom": "rechercher_cve",
        "description": "Cherche les vulnerabilites connues (CVE) d'un produit/version dans la base NVD (NIST), triees par score CVSS. A utiliser apres nmap -sV (quand une version est identifiee).",
        "parametres": {"produit": "nom du logiciel, ex: 'Apache httpd' ou 'OpenSSH'", "version": "optionnel, ex: '2.4.49'"},
        "confirmation": False,
    },
    {
        "nom": "extraire_liens",
        "description": "Recupere une page web et liste ses liens, en isolant les documents (pdf, docx, xlsx, zip, sql, bak, .env...). A combiner avec telecharger_fichier pour recuperer un document.",
        "parametres": {"url": "URL de la page a analyser"},
        "confirmation": False,
    },
    {
        "nom": "enum_repertoires",
        "description": "Enumeration de repertoires/fichiers web (dirbusting) sur une cible autorisee : teste des chemins courants et liste ceux qui existent (code HTTP). 'chemins' optionnel pour une liste perso.",
        "parametres": {"url": "URL de base, ex: 'http://localhost:8080'", "chemins": "optionnel, chemins separes par virgules"},
        "confirmation": False,
    },
    {
        "nom": "extraire_ioc",
        "description": "Extrait les indicateurs de compromission (IOC : IP, domaines, URLs, emails, hashes md5/sha1/sha256, CVE) d'un texte ou d'un fichier/log. Gere le 'defang' (hxxp, [.]).",
        "parametres": {"source": "texte a analyser, OU chemin d'un fichier/log"},
        "confirmation": False,
    },
    {
        "nom": "empreintes_fichier",
        "description": "Calcule les empreintes md5/sha1/sha256 d'un fichier local (forensic, comparaison d'IOC, verification d'integrite).",
        "parametres": {"chemin": "chemin du fichier"},
        "confirmation": False,
    },
    {
        "nom": "detecter_secrets",
        "description": "Scanne un fichier ou dossier local a la recherche de secrets exposes (cles AWS/Google/Stripe, tokens GitHub/Slack, JWT, cles privees, mots de passe en dur). Apercu masque.",
        "parametres": {"chemin": "fichier ou dossier a auditer"},
        "confirmation": False,
    },
    {
        "nom": "lire_fichier",
        "description": "Lit un fichier texte local en lecture seule (config, source, preuve).",
        "parametres": {"chemin": "chemin du fichier"},
        "confirmation": False,
    },
    {
        "nom": "lister_dossier",
        "description": "Liste le contenu d'un dossier local (noms, tailles, type).",
        "parametres": {"chemin": "chemin du dossier (defaut: dossier courant)"},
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
