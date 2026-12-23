"""Interface en ligne de commande : python -m harnai.cli [options] ["question"]"""
import argparse
import sys

from .agent import Agent
from .config import charger
from .llm import ClientOllama, ErreurOllama
from .outils import construire
from .rag import BaseConnaissances


def _demander_validation(nom, args):
    detail = args.get("commande") or args.get("titre") or str(args)
    print(f"\n[VALIDATION] L'agent veut executer '{nom}' (action sensible).")
    print(f"             {detail}")
    if not sys.stdin or not sys.stdin.isatty():
        print("             (pas de terminal interactif -> refuse par defaut)")
        return False
    try:
        rep = input("             Autoriser ? [o/N] ").strip().lower()
    except EOFError:
        return False
    return rep in ("o", "oui", "y", "yes")


def _journal(kind, msg):
    print(f"  · {kind}: {msg}", file=sys.stderr)


def main(argv=None):
    p = argparse.ArgumentParser(description="HARNAI - agent cyber local (Ollama).")
    p.add_argument("question", nargs="?", help="Question ponctuelle (sinon mode interactif).")
    p.add_argument("--modele", help="Surcharge le modele Ollama.")
    p.add_argument("--config", help="Chemin d'un config.json.")
    p.add_argument("--auto", action="store_true",
                   help="Valide automatiquement les ecritures (a eviter).")
    p.add_argument("--silencieux", action="store_true", help="Masque le journal des outils.")
    args = p.parse_args(argv)

    cfg = charger(args.config)
    if args.modele:
        cfg["modele"] = args.modele
    if args.auto:
        cfg["auto_valider_ecriture"] = True

    client = ClientOllama(
        cfg["ollama_url"], cfg["modele"], cfg["temperature"], cfg["num_ctx"],
        cfg.get("num_predict", 512), keep_alive=cfg.get("keep_alive", "30m"),
        reessais=cfg.get("chat_reessais", 3), reessai_pause=cfg.get("reessai_pause", 6),
        on_reessai=lambda n, e: print(f"  (Ollama se charge, reessai {n}...)", file=sys.stderr))

    # verif serveur + modele
    try:
        installes = client.modeles_installes()
    except ErreurOllama as e:
        print(f"[ERREUR] {e}", file=sys.stderr)
        return 2
    court = cfg["modele"].split("/")[-1].split(":")[0].lower()
    if not any(court in m.lower() for m in installes) and cfg["modele"] not in installes:
        print(f"[ATTENTION] Le modele '{cfg['modele']}' n'apparait pas parmi les "
              f"modeles installes : {', '.join(installes) or '(aucun)'}.")
        print("           -> telechargez-le avec :  ollama pull " + cfg["modele"])
        print("           -> ou lancez avec --modele llama3.2 pour tester tout de suite.\n")

    base = BaseConnaissances(cfg["base_connaissances"])
    _, table = construire(base, cfg)
    jr = (lambda *a: None) if args.silencieux else _journal
    # --auto / auto_valider_ecriture : on valide sans demander ; sinon on demande.
    if cfg.get("auto_valider_ecriture"):
        valideur = lambda nom, a: True  # noqa: E731
    else:
        valideur = _demander_validation
    agent = Agent(client, table, cfg, demandeur_validation=valideur, journal=jr)

    print("Chargement du modele en memoire...", file=sys.stderr)
    if not client.precharger():
        print("[ATTENTION] Prechargement echoue ; le 1er message peut etre lent ou "
              "echouer. Verifiez qu'Ollama tourne.", file=sys.stderr)

    print(f"HARNAI pret — modele={cfg['modele']}, {len(base.docs)} chunks, "
          f"{len(table)} outils.\n")

    if args.question:
        r = agent.repondre(args.question)
        print("\n" + r["reponse"])
        return 0

    print("Mode interactif. Tapez votre question (ou 'quit').")
    while True:
        try:
            q = input("\n> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if q.lower() in ("quit", "exit", "q", ""):
            break
        try:
            r = agent.repondre(q)
            print("\n" + r["reponse"])
        except ErreurOllama as e:
            print(f"[ERREUR] {e}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
