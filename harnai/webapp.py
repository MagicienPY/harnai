"""Interface web locale de THE WALKER (theme full black / blanc, style iOS).

Lancement :  python -m harnai.webapp   (ouvre le navigateur)

Serveur stdlib qui sert une page HTML/CSS/JS et expose :
  GET  /api/etat        -> conversation courante, liste des discussions, etat
  POST /api/envoyer     -> lance l'agent sur un message
  POST /api/valider     -> reponse Oui/Non a une action sensible
  POST /api/nouvelle    -> cree et ouvre une nouvelle discussion
  POST /api/ouvrir      -> ouvre une discussion existante (par id)
  POST /api/televerser  -> importe un fichier (base64) -> dossier uploads
Tout tourne en local ; rien n'est expose a l'exterieur.
"""
import base64
import json
import os
import re
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .agent import Agent
from .config import charger
from .llm import ClientOllama, ErreurOllama
from .outils import construire
from .rag import BaseConnaissances

NOM = "THE WALKER"

_LOCK = threading.Lock()
CONVS = []          # [{"id","titre","timeline","historique"}]
COURANT = None
ETAT = {"occupe": False, "pending": None, "statut": "demarrage"}
_CONF = {"event": None, "resultat": False}
AGENT = None
MODELE = ""
DOSSIER_UPLOADS = ""
UPLOAD_MAX = 104_857_600


def _nouvelle_conv():
    conv = {"id": str(int(time.time() * 1000)) + str(len(CONVS)),
            "titre": "Nouvelle discussion", "timeline": [], "historique": []}
    CONVS.append(conv)
    return conv


def _courant():
    return next((c for c in CONVS if c["id"] == COURANT), None)


def _ajouter(role, texte, conv=None):
    with _LOCK:
        c = conv or _courant()
        if c is not None:
            c["timeline"].append({"role": role, "texte": texte})
            if role == "user" and c["titre"] == "Nouvelle discussion":
                c["titre"] = (texte[:38] + "…") if len(texte) > 38 else texte


def _journal(kind, msg):
    _ajouter("etape", f"{kind}: {msg}")


def _valider(nom, args):
    detail = args.get("commande") or args.get("titre") or ", ".join(
        f"{k}={v}" for k, v in args.items()) or nom
    ev = threading.Event()
    with _LOCK:
        _CONF["event"] = ev
        _CONF["resultat"] = False
        ETAT["pending"] = {"nom": nom, "detail": str(detail)[:400]}
    ev.wait()
    with _LOCK:
        ETAT["pending"] = None
    return _CONF["resultat"]


def _basculer(modele):
    """Change le modele courant et le precharge (thread de fond)."""
    global MODELE
    if AGENT is None:
        return
    AGENT.client.modele = modele
    MODELE = modele.split("/")[-1].split(":")[0]
    with _LOCK:
        ETAT["statut"] = f"bascule vers {MODELE}, chargement..."
    ok = AGENT.client.precharger()
    with _LOCK:
        ETAT["statut"] = f"{MODELE} pret" if ok else f"{MODELE} (non precharge)"


def _traiter(message, conv):
    _ajouter("user", message, conv)
    with _LOCK:
        ETAT["occupe"] = True
    try:
        rep = AGENT.repondre(message)["reponse"]
    except ErreurOllama as e:
        rep = f"[erreur Ollama] {e}"
    except Exception as e:  # noqa: BLE001
        rep = f"[erreur] {e}"
    _ajouter("assistant", rep, conv)
    with _LOCK:
        ETAT["occupe"] = False


def _init_agent(cfg):
    global AGENT, COURANT, DOSSIER_UPLOADS, UPLOAD_MAX
    DOSSIER_UPLOADS = cfg.get("dossier_uploads")
    UPLOAD_MAX = cfg.get("upload_max_octets", 104_857_600)
    os.makedirs(DOSSIER_UPLOADS, exist_ok=True)
    conv = _nouvelle_conv()
    COURANT = conv["id"]
    try:
        client = ClientOllama(
            cfg["ollama_url"], cfg["modele"], cfg["temperature"], cfg["num_ctx"],
            cfg.get("num_predict", 512), keep_alive=cfg.get("keep_alive", "30m"),
            reessais=cfg.get("chat_reessais", 3), reessai_pause=cfg.get("reessai_pause", 6),
            on_reessai=lambda n, e: _journal("info", f"Ollama se charge, reessai {n}"))
        base = BaseConnaissances(cfg["base_connaissances"])
        _, table = construire(base, cfg)
        AGENT = Agent(client, table, cfg, demandeur_validation=_valider, journal=_journal)
        AGENT.historique = conv["historique"]
        with _LOCK:
            ETAT["statut"] = "chargement du modele..."
        ok = client.precharger()
        with _LOCK:
            ETAT["statut"] = (f"{len(table)} outils · {len(base.docs)} docs"
                              + ("" if ok else " · modele non precharge"))
    except Exception as e:  # noqa: BLE001
        with _LOCK:
            ETAT["statut"] = f"erreur : {e}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        corps = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def _lire(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            corps = PAGE.replace("__NOM__", NOM).replace("__MODELE__", MODELE).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)
        elif self.path == "/api/modeles":
            try:
                ms = AGENT.client.modeles_installes() if AGENT else []
            except Exception:  # noqa: BLE001
                ms = []
            self._json({"modeles": ms,
                        "courant": AGENT.client.modele if AGENT else ""})
        elif self.path == "/api/etat":
            with _LOCK:
                c = _courant()
                self._json({
                    "timeline": c["timeline"] if c else [],
                    "occupe": ETAT["occupe"], "pending": ETAT["pending"],
                    "statut": ETAT["statut"], "courant": COURANT,
                    "modele": AGENT.client.modele if AGENT else "",
                    "discussions": [{"id": x["id"], "titre": x["titre"]} for x in CONVS],
                })
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        global COURANT
        if self.path == "/api/modele":
            data = self._lire()
            m = (data.get("modele") or "").strip()
            if m and AGENT is not None:
                threading.Thread(target=_basculer, args=(m,), daemon=True).start()
            self._json({"ok": bool(m and AGENT is not None)})
        elif self.path == "/api/envoyer":
            data = self._lire()
            msg = (data.get("message") or "").strip()
            with _LOCK:
                occupe = ETAT["occupe"] or AGENT is None
                conv = _courant()
            if msg and not occupe and conv is not None:
                threading.Thread(target=_traiter, args=(msg, conv), daemon=True).start()
            self._json({"ok": bool(msg and not occupe)})
        elif self.path == "/api/valider":
            data = self._lire()
            _CONF["resultat"] = bool(data.get("ok"))
            if _CONF["event"]:
                _CONF["event"].set()
            self._json({"ok": True})
        elif self.path == "/api/nouvelle":
            with _LOCK:
                occupe = ETAT["occupe"]
            if not occupe:
                conv = _nouvelle_conv()
                COURANT = conv["id"]
                if AGENT is not None:
                    AGENT.historique = conv["historique"]
            self._json({"ok": not occupe, "courant": COURANT})
        elif self.path == "/api/ouvrir":
            data = self._lire()
            with _LOCK:
                occupe = ETAT["occupe"]
                cible = next((c for c in CONVS if c["id"] == data.get("id")), None)
            if cible and not occupe:
                COURANT = cible["id"]
                if AGENT is not None:
                    AGENT.historique = cible["historique"]
            self._json({"ok": bool(cible and not occupe), "courant": COURANT})
        elif self.path == "/api/televerser":
            data = self._lire()
            nom = re.sub(r"[^A-Za-z0-9._-]", "_", data.get("nom") or "fichier")[:128] or "fichier"
            try:
                contenu = base64.b64decode((data.get("b64") or "").split(",")[-1])
            except Exception:  # noqa: BLE001
                self._json({"ok": False, "erreur": "contenu invalide"})
                return
            if len(contenu) > UPLOAD_MAX:
                self._json({"ok": False, "erreur": f"fichier > {UPLOAD_MAX // (1024*1024)} Mo"})
                return
            os.makedirs(DOSSIER_UPLOADS, exist_ok=True)
            chemin = os.path.join(DOSSIER_UPLOADS, nom)
            with open(chemin, "wb") as f:
                f.write(contenu)
            self._json({"ok": True, "chemin": chemin, "nom": nom})
        else:
            self.send_response(404)
            self.end_headers()


PAGE = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title>__NOM__</title>
<style>
  :root{
    --bg:#000; --bg2:#0a0a0a; --panneau:#070707; --bulle:#141414; --bordure:#1e1e1e;
    --txt:#ffffff; --muet:#8a8a8a; --accent:#ffffff;
  }
  *{box-sizing:border-box; -webkit-font-smoothing:antialiased;}
  html,body{height:100%; margin:0;}
  body{
    font-family:-apple-system,"SF Pro Text","SF Pro Display","Segoe UI",system-ui,sans-serif;
    background:var(--bg); color:var(--txt); overflow:hidden;
  }
  .app{display:flex; height:100dvh;}

  /* ----- Sidebar : historique ----- */
  .side{width:264px; flex:0 0 auto; background:var(--panneau); border-right:1px solid var(--bordure);
    display:flex; flex-direction:column; transition:margin-left .25s ease;}
  .side .haut{display:flex; align-items:center; gap:10px; padding:16px 14px 12px;}
  .logo{width:30px;height:30px;border-radius:9px;background:#fff;color:#000;font-weight:800;
    display:flex;align-items:center;justify-content:center;font-size:15px;letter-spacing:-1px;}
  .marque{font-weight:700; font-size:15px; letter-spacing:1px;}
  .neuf{margin:4px 12px 10px; padding:11px 14px; border:1px solid var(--bordure); border-radius:12px;
    background:#0f0f0f; color:var(--txt); cursor:pointer; font-size:13.5px; display:flex;
    align-items:center; gap:9px; transition:.15s;}
  .neuf:hover{background:#161616;} .neuf:active{transform:scale(.98);}
  .neuf b{font-size:17px; line-height:0;}
  .liste{flex:1; overflow-y:auto; padding:6px 8px;}
  .liste::-webkit-scrollbar{width:7px;} .liste::-webkit-scrollbar-thumb{background:#1c1c1c;border-radius:7px;}
  .disc{padding:10px 12px; border-radius:10px; font-size:13px; color:var(--muet); cursor:pointer;
    white-space:nowrap; overflow:hidden; text-overflow:ellipsis; transition:.12s; margin-bottom:2px;}
  .disc:hover{background:#121212; color:var(--txt);}
  .disc.actif{background:#161616; color:var(--txt);}
  .side .bas{padding:12px 14px; border-top:1px solid var(--bordure); font-size:11.5px; color:var(--muet);}
  .pastille{display:inline-flex; align-items:center; gap:7px;}
  .point{width:8px;height:8px;border-radius:50%;background:#2ecc71; box-shadow:0 0 8px #2ecc71;}
  .point.busy{background:#f5a623; box-shadow:0 0 8px #f5a623; animation:pulse 1s infinite;}

  /* ----- Zone principale ----- */
  .main{flex:1; display:flex; flex-direction:column; min-width:0;}
  .topbar{display:flex; align-items:center; gap:12px; padding:14px 18px; border-bottom:1px solid var(--bordure);}
  .burger{display:none; background:none;border:none;color:var(--txt);font-size:20px;cursor:pointer;}
  .topbar .t{font-weight:600; font-size:15px; flex:1; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;}
  .topbar .m{font-size:11.5px; color:var(--muet);}
  .m-select{background:#0f0f0f; color:var(--muet); border:1px solid var(--bordure);
    border-radius:10px; padding:7px 10px; font-size:12px; cursor:pointer; outline:none;
    max-width:260px; transition:.15s;}
  .m-select:hover{color:var(--txt); border-color:#3a3a3a;}
  .m-select option{background:#0b0b0b; color:#fff;}

  #chat{flex:1; overflow-y:auto; padding:24px 18px 10px;}
  #chat{max-width:860px; width:100%; margin:0 auto;}
  #chat::-webkit-scrollbar{width:8px;} #chat::-webkit-scrollbar-thumb{background:#1c1c1c;border-radius:8px;}
  .rang{display:flex; margin:8px 0;}
  .rang.user{justify-content:flex-end;}
  .msg{max-width:80%; padding:11px 15px; border-radius:18px; font-size:14.5px; line-height:1.55;
    white-space:pre-wrap; word-wrap:break-word; animation:pop .26s cubic-bezier(.2,.9,.3,1.2);}
  .user .msg{background:#fff; color:#000; border-bottom-right-radius:6px; font-weight:450;}
  .assistant .msg{background:var(--bulle); color:var(--txt); border:1px solid var(--bordure);
    border-bottom-left-radius:6px;}
  .etape{display:flex; justify-content:center; margin:6px 0;}
  .etape span{font-size:11.5px; color:var(--muet); background:#0c0c0c; border:1px solid var(--bordure);
    padding:4px 12px; border-radius:999px; font-family:ui-monospace,Consolas,monospace;
    display:flex; align-items:center; gap:7px; max-width:85%; animation:pop .22s ease;}
  .etape span::before{content:"";width:6px;height:6px;border-radius:50%;background:#fff;opacity:.6;}
  .fichier span::before{background:#2ecc71; opacity:1;}
  .frappe .msg{display:flex; gap:5px; padding:14px 16px;}
  .pt{width:8px;height:8px;border-radius:50%;background:var(--muet);animation:bounce 1.3s infinite;}
  .pt:nth-child(2){animation-delay:.18s;} .pt:nth-child(3){animation-delay:.36s;}

  .barre{padding:12px 16px calc(12px + env(safe-area-inset-bottom)); border-top:1px solid var(--bordure);}
  .saisie{display:flex; align-items:flex-end; gap:9px; max-width:860px; margin:0 auto;}
  .plus{width:44px;height:44px;flex:0 0 auto;border-radius:50%;border:1px solid var(--bordure);
    background:#0f0f0f;color:var(--txt);font-size:22px;cursor:pointer;transition:.15s;
    display:flex;align-items:center;justify-content:center;}
  .plus:hover{background:#161616;} .plus:active{transform:scale(.92);}
  textarea{flex:1; resize:none; max-height:150px; min-height:44px; padding:11px 16px; border-radius:22px;
    border:1px solid var(--bordure); background:#0c0c0c; color:var(--txt); font:inherit; font-size:14.5px;
    outline:none; transition:.15s;}
  textarea:focus{border-color:#3a3a3a; background:#101010;}
  textarea::placeholder{color:var(--muet);}
  .envoyer{width:44px;height:44px;flex:0 0 auto;border-radius:50%;border:none;cursor:pointer;
    background:#fff;color:#000;font-size:19px;transition:.15s;display:flex;align-items:center;justify-content:center;}
  .envoyer:hover{transform:translateY(-2px);} .envoyer:active{transform:scale(.9);}
  .envoyer:disabled{opacity:.35;cursor:default;transform:none;}

  .overlay{position:fixed; inset:0; background:rgba(0,0,0,.72); backdrop-filter:blur(6px);
    display:none; align-items:center; justify-content:center; z-index:30; animation:fondu .18s ease;}
  .overlay.on{display:flex;}
  .carte{width:min(430px,90vw); background:#0b0b0b; border:1px solid var(--bordure); border-radius:20px;
    padding:22px; text-align:center; animation:monte .26s cubic-bezier(.2,.9,.3,1.2);}
  .carte h3{margin:0 0 6px; font-size:17px;} .carte p{margin:0; color:var(--muet); font-size:13px;}
  .det{font-family:ui-monospace,Consolas,monospace; font-size:12.5px; color:#fff; background:#000;
    border:1px solid var(--bordure); border-radius:12px; padding:10px; margin:12px 0 18px;
    word-break:break-all; max-height:150px; overflow:auto;}
  .actions{display:flex; gap:10px;}
  .actions button{flex:1; padding:12px; border-radius:13px; border:1px solid var(--bordure); font-size:15px;
    font-weight:600; cursor:pointer; transition:.14s;}
  .refuser{background:#0f0f0f; color:var(--txt);}
  .autoriser{background:#fff; color:#000; border-color:#fff;}
  .actions button:active{transform:scale(.96);}

  @keyframes pop{from{opacity:0;transform:translateY(9px) scale(.98);}to{opacity:1;transform:none;}}
  @keyframes bounce{0%,60%,100%{transform:translateY(0);opacity:.5;}30%{transform:translateY(-6px);opacity:1;}}
  @keyframes pulse{0%,100%{opacity:1;}50%{opacity:.4;}}
  @keyframes fondu{from{opacity:0;}to{opacity:1;}}
  @keyframes monte{from{opacity:0;transform:translateY(22px);}to{opacity:1;transform:none;}}

  @media(max-width:720px){
    .side{position:fixed; z-index:40; height:100dvh; margin-left:-264px;}
    .side.ouvert{margin-left:0; box-shadow:0 0 40px #000;}
    .burger{display:block;}
  }
</style>
</head>
<body>
<div class="app">
  <aside class="side" id="side">
    <div class="haut"><div class="logo">W</div><div class="marque">__NOM__</div></div>
    <button class="neuf" onclick="nouvelle()"><b>+</b> Nouvelle discussion</button>
    <div class="liste" id="liste"></div>
    <div class="bas"><span class="pastille"><span class="point" id="point"></span>
      <span id="statut">connexion…</span></span></div>
  </aside>

  <div class="main">
    <div class="topbar">
      <button class="burger" onclick="document.getElementById('side').classList.toggle('ouvert')">☰</button>
      <div class="t">__NOM__</div>
      <select class="m-select" id="modele" onchange="basculer()" title="Modèle Ollama"></select>
    </div>
    <div id="chat"></div>
    <div class="barre">
      <div class="saisie">
        <button class="plus" title="Importer un fichier" onclick="document.getElementById('fichier').click()">+</button>
        <input type="file" id="fichier" style="display:none" onchange="televerser(this)">
        <textarea id="saisie" rows="1" placeholder="Message à __NOM__…"></textarea>
        <button class="envoyer" id="btn" onclick="envoyer()">&#8593;</button>
      </div>
    </div>
  </div>
</div>

<div class="overlay" id="overlay">
  <div class="carte">
    <h3>Validation requise</h3>
    <p>L'agent veut exécuter une action sensible :</p>
    <div class="det" id="detail"></div>
    <div class="actions">
      <button class="refuser" onclick="valider(false)">Refuser</button>
      <button class="autoriser" onclick="valider(true)">Autoriser</button>
    </div>
  </div>
</div>

<script>
const chat=document.getElementById('chat'), saisie=document.getElementById('saisie');
const btn=document.getElementById('btn'), statut=document.getElementById('statut');
const overlay=document.getElementById('overlay'), detail=document.getElementById('detail');
const liste=document.getElementById('liste'), point=document.getElementById('point');
const selModele=document.getElementById('modele');
let rendus=0, pendingActif=false, convCourant=null;

function court(m){return m.split('/').pop().split(':')[0];}
async function chargerModeles(){
  try{
    const r=await (await fetch('/api/modeles')).json();
    if(!r.modeles||!r.modeles.length) return;
    selModele.innerHTML='';
    r.modeles.forEach(m=>{const o=document.createElement('option'); o.value=m; o.textContent=court(m);
      if(m===r.courant||court(m)===court(r.courant||'')) o.selected=true; selModele.appendChild(o);});
  }catch(e){}
}
async function basculer(){
  await fetch('/api/modele',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({modele:selModele.value})});
}
chargerModeles();

function esc(s){const d=document.createElement('div');d.textContent=s;return d.innerHTML;}
function enBas(){chat.scrollTop=chat.scrollHeight;}
function rendre(it){
  if(it.role==='etape'){
    const w=document.createElement('div');
    w.className='etape'+(it.texte.startsWith('fichier')?' fichier':'');
    w.innerHTML='<span>'+esc(it.texte)+'</span>'; chat.appendChild(w);
  }else{
    const r=document.createElement('div'); r.className='rang '+it.role;
    const m=document.createElement('div'); m.className='msg'; m.textContent=it.texte;
    r.appendChild(m); chat.appendChild(r);
  }
  enBas();
}
function frappe(on){
  let f=document.getElementById('frappe');
  if(on&&!f){const r=document.createElement('div');r.className='rang assistant frappe';r.id='frappe';
    r.innerHTML='<div class="msg"><div class="pt"></div><div class="pt"></div><div class="pt"></div></div>';
    chat.appendChild(r);enBas();}
  else if(!on&&f){f.remove();}
}
function majListe(discs,courant){
  liste.innerHTML='';
  discs.slice().reverse().forEach(d=>{
    const e=document.createElement('div'); e.className='disc'+(d.id===courant?' actif':'');
    e.textContent=d.titre; e.onclick=()=>ouvrir(d.id); liste.appendChild(e);
  });
}
async function poll(){
  try{
    const e=await (await fetch('/api/etat')).json();
    statut.textContent=e.statut||''; point.className='point'+(e.occupe?' busy':'');
    if(!selModele.options.length) chargerModeles();
    else if(e.modele && court(selModele.value||'')!==court(e.modele)){
      for(const o of selModele.options){ if(court(o.value)===court(e.modele)){ o.selected=true; break; } }
    }
    majListe(e.discussions, e.courant);
    if(e.courant!==convCourant){ convCourant=e.courant; chat.innerHTML=''; rendus=0; }
    for(let i=rendus;i<e.timeline.length;i++) rendre(e.timeline[i]);
    rendus=e.timeline.length;
    frappe(e.occupe&&!e.pending); btn.disabled=e.occupe;
    if(e.pending&&!pendingActif){pendingActif=true;
      detail.textContent=e.pending.nom+'  —  '+e.pending.detail; overlay.classList.add('on');}
    else if(!e.pending&&pendingActif){pendingActif=false; overlay.classList.remove('on');}
  }catch(err){ statut.textContent='serveur injoignable…'; }
}
setInterval(poll,400); poll();

async function envoyer(){
  const m=saisie.value.trim(); if(!m) return;
  saisie.value=''; saisie.style.height='auto';
  await fetch('/api/envoyer',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message:m})});
  poll();
}
async function valider(ok){ overlay.classList.remove('on'); pendingActif=false;
  await fetch('/api/valider',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ok})}); }
async function nouvelle(){ await fetch('/api/nouvelle',{method:'POST'}); poll(); }
async function ouvrir(id){ await fetch('/api/ouvrir',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({id})}); poll(); }

function televerser(input){
  const f=input.files[0]; if(!f) return;
  const fr=new FileReader();
  fr.onload=async()=>{
    const r=await (await fetch('/api/televerser',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({nom:f.name, b64:fr.result})})).json();
    if(r.ok){
      const w=document.createElement('div'); w.className='etape fichier';
      w.innerHTML='<span>fichier importé : '+esc(r.nom)+'</span>'; chat.appendChild(w); enBas();
      saisie.value=(saisie.value?saisie.value+' ':'')+r.chemin; saisie.focus();
    }else{ alert('Import échoué : '+(r.erreur||'')); }
  };
  fr.readAsDataURL(f); input.value='';
}
saisie.addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();envoyer();}});
saisie.addEventListener('input',()=>{saisie.style.height='auto';saisie.style.height=Math.min(saisie.scrollHeight,150)+'px';});
</script>
</body>
</html>"""


def main():
    global MODELE
    cfg = charger()
    MODELE = cfg["modele"].split("/")[-1].split(":")[0]
    threading.Thread(target=_init_agent, args=(cfg,), daemon=True).start()
    httpd = None
    for p in range(8700, 8720):
        try:
            httpd = ThreadingHTTPServer(("127.0.0.1", p), Handler)
            port = p
            break
        except OSError:
            continue
    if httpd is None:
        print("Impossible d'ouvrir un port local (8700-8719).")
        return 1
    url = f"http://127.0.0.1:{port}"
    print(f"{NOM} (interface web) : {url}")
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001
        pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
