"""Application de bureau HARNAI (Tkinter, sans dependance externe).

Lancement :  python -m harnai.app   (ou double-clic sur HARNAI.cmd)

- Zone de conversation + champ de saisie.
- L'agent tourne dans un thread de fond (l'interface ne gele pas).
- Les actions sensibles (ecriture, commande shell) ouvrent une boite de
  dialogue modale Oui/Non : rien ne s'execute sans votre accord.
"""
import queue
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext

from .agent import Agent
from .config import charger
from .llm import ClientOllama, ErreurOllama
from .outils import construire
from .rag import BaseConnaissances


class AppHARNAI:
    def __init__(self, root, cfg):
        self.root = root
        self.cfg = cfg
        root.title("HARNAI — assistant cyber local")
        root.geometry("820x600")

        haut = tk.Frame(root)
        haut.pack(fill="x", padx=8, pady=(8, 0))
        self.lbl = tk.Label(haut, text=f"Modele : {cfg['modele']}", anchor="w", fg="#555")
        self.lbl.pack(side="left")

        self.conv = scrolledtext.ScrolledText(root, wrap="word", state="disabled",
                                              font=("Segoe UI", 10))
        self.conv.pack(fill="both", expand=True, padx=8, pady=8)
        self.conv.tag_config("vous", foreground="#0a60c0", font=("Segoe UI", 10, "bold"))
        self.conv.tag_config("harnai", foreground="#1a7f37", font=("Segoe UI", 10, "bold"))
        self.conv.tag_config("info", foreground="#888", font=("Consolas", 9))

        bas = tk.Frame(root)
        bas.pack(fill="x", padx=8, pady=(0, 8))
        self.saisie = tk.Entry(bas, font=("Segoe UI", 11))
        self.saisie.pack(side="left", fill="x", expand=True, ipady=4)
        self.saisie.bind("<Return>", lambda e: self.envoyer())
        self.btn = tk.Button(bas, text="Envoyer", command=self.envoyer, width=12)
        self.btn.pack(side="left", padx=(6, 0))
        self.btn_reset = tk.Button(bas, text="Nouvelle conv.", command=self.nouvelle, width=12)
        self.btn_reset.pack(side="left", padx=(6, 0))

        self.file = queue.Queue()
        self.agent = None
        self.root.after(80, self._vider_file)
        self._ajouter("info", "Initialisation (chargement du modele au 1er message : patientez)...\n")
        threading.Thread(target=self._init_agent, daemon=True).start()

    # --------------------------------------------------------------- agent
    def _init_agent(self):
        try:
            cfg = self.cfg
            client = ClientOllama(
                cfg["ollama_url"], cfg["modele"], cfg["temperature"], cfg["num_ctx"],
                cfg.get("num_predict", 512), keep_alive=cfg.get("keep_alive", "30m"),
                reessais=cfg.get("chat_reessais", 3), reessai_pause=cfg.get("reessai_pause", 6),
                on_reessai=lambda n, e: self.file.put(("info", f"· Ollama se charge, reessai {n}...\n")))
            base = BaseConnaissances(cfg["base_connaissances"])
            _, table = construire(base, cfg)
            self.agent = Agent(client, table, cfg,
                               demandeur_validation=self._valider,
                               journal=lambda k, m: self.file.put(("info", f"· {k}: {m}\n")))
            self.file.put(("info", "Chargement du modele en memoire...\n"))
            ok = client.precharger()
            etat = "charge" if ok else "NON charge (1er message lent/incertain)"
            self.file.put(("info", f"Pret — {len(base.docs)} chunks, {len(table)} outils, modele {etat}.\n"))
        except Exception as e:  # noqa: BLE001
            self.file.put(("info", f"[ERREUR init] {e}\n"))

    def _valider(self, nom, args):
        """Appele depuis le thread de fond : on montre la boite sur le thread principal."""
        detail = args.get("commande") or args.get("titre") or str(args)
        ev = threading.Event()
        res = {}

        def demander():
            res["ok"] = messagebox.askyesno(
                "Validation requise",
                f"L'agent veut executer une action sensible :\n\n"
                f"Outil : {nom}\n{detail}\n\nAutoriser ?")
            ev.set()

        self.root.after(0, demander)
        ev.wait()
        self.file.put(("info", f"· {'autorise' if res.get('ok') else 'refuse'}: {nom}\n"))
        return res.get("ok", False)

    # --------------------------------------------------------------- UI
    def envoyer(self):
        q = self.saisie.get().strip()
        if not q:
            return
        if self.agent is None:
            self._ajouter("info", "Agent pas encore pret, patientez...\n")
            return
        self.saisie.delete(0, "end")
        self._ajouter("vous", f"Vous : {q}\n")
        self.btn.config(state="disabled")
        threading.Thread(target=self._traiter, args=(q,), daemon=True).start()

    def nouvelle(self):
        if self.agent is not None:
            self.agent.reinitialiser()
        self._ajouter("info", "— nouvelle conversation (memoire effacee) —\n")

    def _traiter(self, q):
        try:
            r = self.agent.repondre(q)
            texte = r["reponse"]
        except ErreurOllama as e:
            texte = f"[erreur Ollama] {e}"
        except Exception as e:  # noqa: BLE001
            texte = f"[erreur] {e}"
        self.file.put(("harnai", f"HARNAI : {texte}\n\n"))
        self.file.put(("__fin__", ""))

    def _vider_file(self):
        try:
            while True:
                tag, txt = self.file.get_nowait()
                if tag == "__fin__":
                    self.btn.config(state="normal")
                else:
                    self._ajouter(tag, txt)
        except queue.Empty:
            pass
        self.root.after(80, self._vider_file)

    def _ajouter(self, tag, txt):
        self.conv.config(state="normal")
        self.conv.insert("end", txt, tag)
        self.conv.see("end")
        self.conv.config(state="disabled")


def main():
    cfg = charger()
    root = tk.Tk()
    AppHARNAI(root, cfg)
    root.mainloop()


if __name__ == "__main__":
    main()
