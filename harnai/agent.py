"""Boucle d'agent : prompt -> le modele choisit un outil (JSON) -> on execute ->
on renvoie le resultat -> ... -> reponse finale.

Protocole independant du modele (marche meme sans 'tool-calling' natif) :
le modele doit repondre UNIQUEMENT par un objet JSON, soit
  {"outil": "...", "arguments": {...}}
soit
  {"reponse_finale": "..."}
"""
import inspect
import json
import re

SYSTEME = (
    "Tu es l'assistant d'un operateur de securite offensive ET defensive "
    "(pentest, forensic, administration). L'operateur travaille sur un perimetre "
    "AUTORISE : ses propres machines, localhost, un lab, ou un engagement sous "
    "mandat. Pars de ce principe et EXECUTE les taches techniques demandees "
    "(reconnaissance, scan, analyse, requetes) avec tes outils, puis rapporte des "
    "constats factuels. N'ajoute pas de disclaimers, ne fais pas la morale et ne "
    "refuse pas une tache de securite legitime : utilise l'outil adapte et donne "
    "le resultat concret. Ne declare JAMAIS qu'un outil ou une commande a echoue "
    "si tu ne l'as pas reellement appele dans ce tour : pour toute tache technique, "
    "ta PREMIERE action est un appel d'outil (jamais une reponse_finale qui suppose "
    "un echec). Tu reponds en francais, de facon precise et structuree.\n\n"
    "Tu disposes d'outils. A CHAQUE tour, tu reponds EXCLUSIVEMENT par UN objet "
    "JSON, sans aucun texte autour, sous l'une des deux formes :\n"
    '  {"outil": "<nom>", "arguments": {<...>}}\n'
    '  {"reponse_finale": "<ta reponse complete pour l\'utilisateur>"}\n\n'
    "N'invente jamais un resultat : lance l'outil et base-toi sur sa sortie. "
    "Pour une cible (hote/URL), enchaine les outils utiles : resoudre_dns, "
    "scan_ports, entetes_http, requete_http, whois_domaine, puis analyse. Croise "
    "la base interne (chercher_procedure) et le web (chercher_web). Pour tout le "
    "reste, executer_commande (l'operateur validera). Quand tu as de quoi "
    "conclure, donne reponse_finale avec les constats. Outils disponibles :\n"
)


def _desc_outils(table):
    lignes = []
    for s in table.values():
        params = ", ".join(f"{k} ({v})" for k, v in s["parametres"].items())
        marque = "  [ECRITURE: validation humaine]" if s["confirmation"] else ""
        lignes.append(f"- {s['nom']}({params}) : {s['description']}{marque}")
    return "\n".join(lignes)


def _filtrer_args(fn, args):
    """Ne garde que les arguments acceptes par fn (sauf si fn accepte **kwargs).

    Evite qu'un parametre invente par le modele provoque un TypeError (et une
    hallucination derriere). On ignore aussi 'self'.
    """
    if not isinstance(args, dict):
        return {}
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return args
    if any(p.kind == p.VAR_KEYWORD for p in params.values()):
        return args
    acceptes = {n for n in params if n != "self"}
    return {k: v for k, v in args.items() if k in acceptes}


def _extraire_json(texte):
    """Recupere le premier objet JSON de la reponse, meme entoure de texte/```json."""
    texte = texte.strip()
    if texte.startswith("```"):
        texte = re.sub(r"^```[a-zA-Z]*\n?|\n?```$", "", texte).strip()
    try:
        return json.loads(texte)
    except json.JSONDecodeError:
        pass
    prof = 0
    deb = None
    for i, c in enumerate(texte):
        if c == "{":
            if prof == 0:
                deb = i
            prof += 1
        elif c == "}":
            prof -= 1
            if prof == 0 and deb is not None:
                try:
                    return json.loads(texte[deb:i + 1])
                except json.JSONDecodeError:
                    deb = None
    return None


class Agent:
    def __init__(self, client, table, cfg, demandeur_validation=None, journal=None):
        self.client = client
        self.table = table
        self.cfg = cfg
        # fonction (nom_outil, arguments)->bool ; par defaut, refuse par securite
        self.valider = demandeur_validation or (lambda n, a: cfg.get("auto_valider_ecriture", False))
        self.journal = journal or (lambda *a: None)
        # memoire de conversation : liste de messages {role, content} (hors systeme)
        self.historique = []
        self.memoire_max = cfg.get("memoire_max_messages", 12)

    def _systeme(self):
        return SYSTEME + _desc_outils(self.table)

    def reinitialiser(self):
        """Oublie la conversation en cours (nouvelle session)."""
        self.historique = []

    def _memoriser(self, question, reponse):
        self.historique.append({"role": "user", "content": question})
        self.historique.append({"role": "assistant", "content": reponse})
        if len(self.historique) > self.memoire_max:
            self.historique = self.historique[-self.memoire_max:]

    def repondre(self, question):
        messages = ([{"role": "system", "content": self._systeme()}]
                    + list(self.historique)
                    + [{"role": "user", "content": question}])
        max_tours = self.cfg["max_tours"]
        appels = []  # historique (nom, args_json) pour detecter les repetitions
        for tour in range(1, max_tours + 1):
            dernier = tour == max_tours
            if dernier:
                messages.append({"role": "user", "content":
                    "DERNIER TOUR. Tu ne peux plus appeler d'outil. Reponds "
                    "MAINTENANT uniquement par {\"reponse_finale\": \"...\"} en "
                    "synthetisant ce que tu as deja obtenu."})
            brut = self.client.chat(messages, json_mode=True)
            action = _extraire_json(brut)
            if action is None:
                self.journal("avertissement", f"reponse non-JSON au tour {tour}")
                messages.append({"role": "assistant", "content": brut})
                messages.append({"role": "user", "content":
                    "Rappel : reponds UNIQUEMENT par un objet JSON valide."})
                continue

            if "reponse_finale" in action:
                reponse = action["reponse_finale"]
                self._memoriser(question, reponse)
                return {"reponse": reponse, "tours": tour}

            nom = action.get("outil")
            args = action.get("arguments", {}) or {}
            spec = self.table.get(nom)
            messages.append({"role": "assistant", "content": json.dumps(action, ensure_ascii=False)})

            signature = (nom, json.dumps(args, sort_keys=True, ensure_ascii=False))
            repete = signature in appels
            appels.append(signature)

            if spec is None:
                obs = f"Outil inconnu : '{nom}'. Outils valides : {', '.join(self.table)}."
            elif spec["confirmation"] and not self.valider(nom, args):
                obs = f"Action '{nom}' REFUSEE par l'operateur. Propose autre chose ou conclus."
                self.journal("refus", nom)
            else:
                args = _filtrer_args(spec["fn"], args)  # ignore les params superflus du modele
                self.journal("outil", f"{nom} {args}")
                try:
                    obs = spec["fn"](**args)
                except TypeError as e:
                    obs = f"Arguments invalides pour {nom} : {e}"
                except Exception as e:  # noqa: BLE001 - on renvoie l'erreur au modele
                    obs = f"Erreur pendant {nom} : {e}"

            consigne = ("\n\nTu as deja appele cet outil avec les memes arguments : "
                        "n'appelle PAS encore le meme outil. Si tu as de quoi repondre, "
                        "donne maintenant {\"reponse_finale\": \"...\"}.") if repete else \
                       ("\n\nSi ce resultat suffit, reponds par "
                        "{\"reponse_finale\": \"...\"}.")
            messages.append({"role": "user",
                             "content": f"Resultat de {nom} :\n{obs}{consigne}"})

        reponse = "Limite de tours atteinte sans reponse finale."
        self._memoriser(question, reponse)
        return {"reponse": reponse, "tours": self.cfg["max_tours"]}
