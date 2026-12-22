# HARNAI — harnais d'agent cyber, local

Petit *harness* (agent + outils) autour d'un modèle local servi par **Ollama**.
Modèle visé : **`fdtn-ai/Foundation-Sec-8B`** (celui de votre fine-tuning LoRA).
Aucune dépendance Python externe : tout utilise la bibliothèque standard.

## Ce que ça fait

Une boucle d'agent : on pose une question → le modèle choisit un **outil** (au
format JSON) → le harnais l'exécute → le résultat revient au modèle → … → réponse
finale. Le protocole JSON est **indépendant du modèle** : il marche même sans
« tool-calling » natif (donc avec Foundation-Sec de base).

### Les outils

| Outil | Rôle | Écriture ? |
|---|---|---|
| `chercher_procedure(question)` | Recherche (TF-IDF) dans votre base documentaire cyber | non |
| `lire_rapport(source)` | Texte complet d'un document de la base | non |
| `analyser_journal(chemin)` | Analyse d'un log (niveaux, IP, erreurs), **confinée** au dossier `bac/journaux` | non |
| `rediger_rapport(titre, contenu)` | Écrit un rapport Markdown dans `bac/rapports` | **oui → validation humaine** |

Garde-fous : les outils en lecture seule tournent librement ; l'écriture demande
une **validation** (refusée par défaut, et toujours refusée sans terminal). Le
lecteur de logs est **sandboxé** (pas de `..`, pas de sortie du dossier autorisé).
Une limite `max_tours` arrête les boucles.

## Installation

Rien à installer côté Python (stdlib seule). Il faut juste **Ollama** lancé.

### Le modèle

Foundation-Sec n'est pas encore téléchargé localement. Options :

```powershell
# 1) Modèle visé (base de votre LoRA) — ~4,9 Go, format instruct recommandé pour l'agent
ollama pull hf.co/fdtn-ai/Foundation-Sec-8B-Instruct-Q4_K_M-GGUF

# 2) Une fois VOTRE LoRA exporté en GGUF et importé dans Ollama (ex. 'foundation-sec-cyber'),
#    mettez ce nom dans config.json -> "modele".

# 3) Pour itérer vite sans téléchargement, un modèle déjà présent :
#    --modele llama3.2   ou   --modele qwen2.5-coder:7b
```

> Note matériel : RTX 2060 (6 Go). Un modèle 8B Q4 (~5 Go) ne tient pas entièrement
> en VRAM : Ollama décharge une partie sur le CPU, donc c'est lent mais fonctionnel.
> Fermez les applis qui occupent le GPU pour accélérer.

## Utilisation

```powershell
# Question ponctuelle
python -m harnai.cli "Analyse exemple.log et dis-moi s'il y a une attaque."

# Mode interactif
python -m harnai.cli

# Changer de modèle à la volée
python -m harnai.cli --modele qwen2.5-coder:7b "..."
```

Déposez vos logs dans `bac/journaux/` et vos rapports générés arrivent dans
`bac/rapports/`. La base de connaissances par défaut est `harnai_data/chunks.jsonl`
(format JSONL `{id,source,titre,text}` — **à fournir**, voir `harnai_data/README.md` ;
le corpus de développement n'est pas inclus dans ce dépôt).

## Configuration — `config.json`

- `modele` : nom du modèle Ollama
- `max_tours` : nombre max d'allers-retours outils
- `base_connaissances` : fichier JSONL de chunks `{id,source,titre,text}`
- `dossier_journaux` / `dossier_rapports` : dossiers du « bac à sable »
- `auto_valider_ecriture` : **laisser à `false`** (sinon l'écriture ne demande plus l'accord)

## Tests

```powershell
python tests/test_horsligne.py
```

6 tests hors-ligne (RAG, parsing JSON, sandbox anti-évasion, refus et approbation
d'écriture, boucle outil→contexte) — aucun n'appelle le LLM.

## Structure

```
harnai/
  config.py   chargement config
  llm.py      client Ollama (/api/chat)
  rag.py      recherche lexicale TF-IDF (pur Python)
  outils.py   les 4 outils + schémas + sandbox
  agent.py    boucle d'agent + anti-boucle + protocole JSON
  cli.py      interface ligne de commande
config.json   paramètres
harnai_data/  base de connaissances (chunks.jsonl)
bac/          journaux (entrée) et rapports (sortie)
tests/        tests hors-ligne
```
