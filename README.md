# THE WALKER — harnais d'agent cyber, local

Petit *harness* (agent + outils) autour d'un modèle local servi par **Ollama**.
(Le paquet Python et les commandes restent `harnai` ; « THE WALKER » est le nom de l'application.)
Modèle par défaut : **`fdtn-ai/Foundation-Sec-1.1-8B-Instruct`** (cyber,
instruction-tuned — testé, suit le protocole d'outils). La **base**
`fdtn-ai/Foundation-Sec-8B` est la cible du fine-tuning LoRA ; elle ne suit pas
le protocole telle quelle (modèle de base). Aucune dépendance Python externe.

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
| `chercher_web(question)` | Recherche web (DuckDuckGo) pour croiser avec la base interne | non |
| `resoudre_dns(hote)` | Résolution DNS (IPv4/IPv6, nom canonique) | non |
| `whois_domaine(domaine)` | WHOIS d'un domaine ou d'une IP | non |
| `entetes_http(url)` | Statut + en-têtes HTTP(S) (fingerprint serveur, cookies, en-têtes de sécu) | non |
| `requete_http(url)` | GET d'une URL : statut + extrait du corps | non |
| `telecharger_fichier(url, nom)` | Récupère un fichier depuis une URL vers `bac/telechargements/` (confiné, plafonné, non exécuté) | non |
| `extraire_liens(url)` | Récupère une page et liste ses liens, en isolant les documents (pdf, docx, zip, sql, .env…) | non |
| `scan_ports(hote, ports)` | Scan TCP connect (ports communs par défaut) | non |
| `nmap_scan(cible, options)` | Scan nmap (ports/services/versions) si nmap est installé | non |
| `enum_repertoires(url, chemins)` | Énumération de répertoires web (dirbusting) : liste les chemins existants | non |
| `rechercher_cve(produit, version)` | Vulnérabilités connues (CVE) via la base NVD, triées par score CVSS | non |
| `indexer_document(chemin)` | Ajoute un fichier/dossier (txt, md, pdf, docx…) à la base RAG, cherchable aussitôt | non |
| `detecter_secrets(chemin)` | Scanne un fichier/dossier pour des secrets exposés (clés, tokens, mots de passe) ; aperçu masqué | non |
| `empreintes_fichier(chemin)` | Empreintes md5/sha1/sha256 d'un fichier (forensic, comparaison d'IOC) | non |
| `extraire_ioc(source)` | Extrait les IOC (IP, domaines, URLs, emails, hashes, CVE) d'un texte/log ; gère le defang | non |
| `lire_fichier(chemin)` | Lecture seule d'un fichier texte local | non |
| `lister_dossier(chemin)` | Contenu d'un dossier local | non |
| `rediger_rapport(titre, contenu)` | Écrit un rapport Markdown dans `bac/rapports` | **oui → validation humaine** |
| `executer_commande(commande)` | Exécute une commande shell (nmap, etc.) | **oui → validation humaine** |

Garde-fous : les outils en lecture seule tournent librement ; l'écriture **et
l'exécution de commandes** demandent une **validation** humaine (refusée par
défaut, et toujours refusée sans terminal interactif). Le lecteur de logs est
**sandboxé** (pas de `..`, pas de sortie du dossier autorisé). Une limite
`max_tours` arrête les boucles.

> ⚠️ **Autorisation.** Les outils de reconnaissance (scan, DNS, WHOIS, HTTP) et
> `executer_commande` agissent sur les cibles que vous indiquez. Ne les utilisez
> que sur **vos propres systèmes, localhost / un lab, ou un périmètre sous mandat**.
> Scanner ou tester un tiers sans autorisation écrite est illégal.
>
> **`executer_commande`** donne au modèle un accès shell : chaque commande vous est
> soumise avant exécution — **lisez-la avant d'autoriser**. N'activez jamais
> `auto_valider_ecriture` si cet outil est présent.

## Installation

Rien à installer côté Python (stdlib seule). Il faut juste **Ollama** lancé.

Optionnel, pour l'outil `nmap_scan` : installez **nmap** (`winget install Insecure.Nmap`,
droits admin requis). Sans lui, `nmap_scan` renvoie une aide et vous gardez `scan_ports`.

### Le modèle

Foundation-Sec n'est pas encore téléchargé localement. Options :

```powershell
# 1) Modèle par défaut (cyber, instruction-tuned) — ~4,9 Go
ollama pull huggingface.co/fdtn-ai/Foundation-Sec-1.1-8B-Instruct-Q4_K_M-GGUF

# 2) Base de votre LoRA (modèle de complétion, ne suit pas le protocole tel quel) :
ollama pull huggingface.co/fdtn-ai/Foundation-Sec-8B-Q4_K_M-GGUF

# 3) Une fois VOTRE LoRA exporté en GGUF et importé dans Ollama (ex. 'foundation-sec-cyber'),
#    mettez ce nom dans config.json -> "modele".

# 4) Pour itérer vite : --modele qwen2.5-coder:7b   (déjà présent, bon tool-caller)
```

> Note `hf.co` vs `huggingface.co` : avec Ollama 0.32, `ollama pull hf.co/...`
> échoue (« realm host does not match »). Utilisez le host `huggingface.co`.

> Note matériel : RTX 2060 (6 Go). Un modèle 8B Q4 (~5 Go) ne tient pas entièrement
> en VRAM : Ollama décharge une partie sur le CPU, donc c'est lent mais fonctionnel.
> Fermez les applis qui occupent le GPU pour accélérer.

### Stabilité Ollama

Sur une machine modeste, le (re)chargement d'un gros modèle peut faire échouer la
première requête (HTTP 500 « apply-template / dial tcp »). HARNAI atténue ça :
**préchargement** au démarrage (CLI et app), **`keep_alive`** pour garder le modèle
en mémoire entre les tours, et **réessais automatiques** sur ces erreurs transitoires.
Si l'instabilité persiste, mettez Ollama à jour (`winget upgrade Ollama.Ollama`).

## Utilisation

### Application (interface web locale, style iOS)

Double-cliquez sur **`HARNAI.cmd`**, ou :

```powershell
python -m harnai.webapp
```

Un petit serveur local démarre et ouvre le navigateur sur `http://127.0.0.1:8700`.
Interface **THE WALKER** : thème **full black / blanc**, **sidebar avec l'historique
des discussions** (plusieurs conversations, clic pour basculer), **import de fichier**
(bouton +, enregistré dans `bac/uploads/` et prêt à être analysé/indexé), **indicateur
d'état** (point + nombre d'outils), bulles arrondies et animations (apparition,
points de frappe). Les étapes d'outils s'affichent en direct ; les actions sensibles
(commande shell, écriture) ouvrent une **modale Autoriser / Refuser**.
Chaque discussion garde sa **mémoire**. Un **sélecteur de modèle** dans la barre du
haut permet de basculer entre les modèles Ollama installés (ex. Foundation-Sec ↔
`qwen2.5-coder:7b`, qui enchaîne mieux les outils) sans rien éditer. Tout reste en
local. Aucune dépendance (stdlib).

Ancienne fenêtre native (Tkinter) toujours disponible : `python -m harnai.app`.

### Ligne de commande

```powershell
# Question ponctuelle
python -m harnai.cli "Analyse exemple.log et dis-moi s'il y a une attaque."

# Mode interactif
python -m harnai.cli

# Changer de modèle à la volée
python -m harnai.cli --modele qwen2.5-coder:7b "..."
```

Pour **enrichir la base de connaissances** avec vos documents (PDF, Word, txt,
md…), soit l'agent le fait via l'outil `indexer_document`, soit en ligne de
commande :

```powershell
python -m harnai.ingest "C:\chemin\vers\mes_docs"   # fichier ou dossier
```

(PDF/Word nécessitent `pypdf` / `python-docx` installés ; les formats texte
marchent sans dépendance.)

Déposez vos logs dans `bac/journaux/` et vos rapports générés arrivent dans
`bac/rapports/`. La base de connaissances par défaut est `harnai_data/chunks.jsonl`
(format JSONL `{id,source,titre,text}` — **à fournir**, voir `harnai_data/README.md` ;
le corpus de développement n'est pas inclus dans ce dépôt).

## Configuration — `config.json`

- `modele` : nom du modèle Ollama
- `max_tours` : nombre max d'allers-retours outils
- `base_connaissances` : fichier JSONL de chunks `{id,source,titre,text}`
- `dossier_journaux` / `dossier_rapports` : dossiers du « bac à sable »
- `web_timeout` / `cmd_timeout` : délais max (s) pour la recherche web et les commandes
- `dirb_timeout` / `dirb_max` / `dirb_workers` : timeout, nombre max de chemins et parallélisme du dirbusting
- `cve_timeout` / `cve_max` : timeout et nombre max de CVE renvoyées (base NVD)
- `memoire_max_messages` : taille max de la mémoire de conversation (en messages)
- `keep_alive` : durée pendant laquelle Ollama garde le modèle en mémoire (ex. `"30m"`)
- `chat_reessais` / `reessai_pause` : réessais auto et pause (s) sur erreur transitoire
- `auto_valider_ecriture` : **laisser à `false`** (sinon écriture et commandes ne demandent plus l'accord)

## Tests

```powershell
python tests/test_horsligne.py
```

31 tests hors-ligne (RAG, parsing JSON, sandbox anti-évasion, refus et approbation
d'écriture, blocage de commande non validée, parsing web, exécution shell,
boucle outil→contexte) — aucun n'appelle le LLM.

## Structure

```
harnai/
  config.py   chargement config
  llm.py      client Ollama (/api/chat)
  rag.py      recherche lexicale TF-IDF (pur Python)
  outils.py   les 21 outils + schémas + sandbox + recherche web
  agent.py    boucle d'agent + anti-boucle + protocole JSON
  cli.py      interface ligne de commande
  ingest.py   ingestion de documents dans la base RAG
  app.py      ancienne fenetre Tkinter
  webapp.py   interface web locale (style iOS, bleu nuit)
HARNAI.cmd    lanceur de l'application (double-clic)
config.json   paramètres
harnai_data/  base de connaissances (chunks.jsonl)
bac/          journaux (entrée) et rapports (sortie)
tests/        tests hors-ligne
```
