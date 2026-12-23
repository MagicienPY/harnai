"""Chargement de la configuration."""
import json
import os

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DEFAUTS = {
    "modele": "huggingface.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q4_K_M-GGUF",
    "ollama_url": "http://localhost:11434",
    "temperature": 0.2,
    "num_ctx": 4096,
    "num_predict": 512,
    "max_tours": 10,
    "web_timeout": 12,
    "cmd_timeout": 30,
    "net_timeout": 6,
    "http_timeout": 12,
    "scan_timeout": 0.6,
    "scan_max_ports": 400,
    "lecture_max_octets": 20000,
    "nmap_timeout": 300,
    "dirb_timeout": 5,
    "dirb_max": 200,
    "dirb_workers": 8,
    "cve_timeout": 15,
    "cve_max": 8,
    "dl_timeout": 30,
    "dl_max_octets": 50000000,
    "upload_max_octets": 104857600,
    "hash_max_octets": 500000000,
    "memoire_max_messages": 12,
    "keep_alive": "30m",
    "chat_reessais": 3,
    "reessai_pause": 6,
    "base_connaissances": "harnai_data/chunks.jsonl",
    "dossier_journaux": "bac/journaux",
    "dossier_rapports": "bac/rapports",
    "dossier_telechargements": "bac/telechargements",
    "dossier_uploads": "bac/uploads",
    "auto_valider_ecriture": False,
}


def charger(chemin=None):
    cfg = dict(DEFAUTS)
    chemin = chemin or os.path.join(RACINE, "config.json")
    if os.path.exists(chemin):
        with open(chemin, encoding="utf-8") as f:
            cfg.update(json.load(f))
    # Chemins relatifs -> absolus (par rapport a la racine du projet)
    for cle in ("base_connaissances", "dossier_journaux", "dossier_rapports",
                "dossier_telechargements", "dossier_uploads"):
        v = cfg.get(cle)
        if v and not os.path.isabs(v):
            cfg[cle] = os.path.join(RACINE, v)
    return cfg
