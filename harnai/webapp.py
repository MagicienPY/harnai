"""Interface web locale de HARNAI (style iOS, bleu nuit / blanc, animations).

Lancement :  python -m harnai.webapp   (ouvre le navigateur sur http://localhost:<port>)

Un petit serveur stdlib sert une page HTML/CSS/JS et expose :
  GET  /api/etat      -> timeline, occupe, validation en attente
  POST /api/envoyer   -> lance l'agent sur un message (thread de fond)
  POST /api/valider   -> reponse Oui/Non a une action sensible
  POST /api/nouvelle  -> efface la memoire de conversation
Tout tourne en local ; rien n'est expose a l'exterieur.
"""
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .agent import Agent
from .config import charger
from .llm import ClientOllama, ErreurOllama
from .outils import construire
from .rag import BaseConnaissances

_LOCK = threading.Lock()
ETAT = {"timeline": [], "occupe": False, "pending": None, "statut": "demarrage"}
_CONF = {"event": None, "resultat": False}
AGENT = None
MODELE = ""


def _ajouter(role, texte):
    with _LOCK:
        ETAT["timeline"].append({"role": role, "texte": texte})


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


def _traiter(message):
    _ajouter("user", message)
    with _LOCK:
        ETAT["occupe"] = True
    try:
        rep = AGENT.repondre(message)["reponse"]
    except ErreurOllama as e:
        rep = f"[erreur Ollama] {e}"
    except Exception as e:  # noqa: BLE001
        rep = f"[erreur] {e}"
    _ajouter("assistant", rep)
    with _LOCK:
        ETAT["occupe"] = False


def _init_agent(cfg):
    global AGENT
    try:
        client = ClientOllama(
            cfg["ollama_url"], cfg["modele"], cfg["temperature"], cfg["num_ctx"],
            cfg.get("num_predict", 512), keep_alive=cfg.get("keep_alive", "30m"),
            reessais=cfg.get("chat_reessais", 3), reessai_pause=cfg.get("reessai_pause", 6),
            on_reessai=lambda n, e: _journal("info", f"Ollama se charge, reessai {n}"))
        base = BaseConnaissances(cfg["base_connaissances"])
        _, table = construire(base, cfg)
        AGENT = Agent(client, table, cfg, demandeur_validation=_valider, journal=_journal)
        with _LOCK:
            ETAT["statut"] = "chargement du modele..."
        ok = client.precharger()
        with _LOCK:
            ETAT["statut"] = (f"pret — {len(base.docs)} chunks, {len(table)} outils"
                              + ("" if ok else " (modele non precharge)"))
    except Exception as e:  # noqa: BLE001
        with _LOCK:
            ETAT["statut"] = f"erreur d'initialisation : {e}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _envoyer_json(self, obj, code=200):
        corps = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(corps)))
        self.end_headers()
        self.wfile.write(corps)

    def _lire_json(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return {}

    def do_GET(self):
        if self.path == "/" or self.path.startswith("/?"):
            corps = PAGE.replace("__MODELE__", MODELE).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(corps)))
            self.end_headers()
            self.wfile.write(corps)
        elif self.path == "/api/etat":
            with _LOCK:
                self._envoyer_json({"timeline": ETAT["timeline"], "occupe": ETAT["occupe"],
                                    "pending": ETAT["pending"], "statut": ETAT["statut"]})
        else:
            self.send_response(404)
            self.end_headers()

    def do_POST(self):
        if self.path == "/api/envoyer":
            data = self._lire_json()
            msg = (data.get("message") or "").strip()
            with _LOCK:
                occupe = ETAT["occupe"] or AGENT is None
            if msg and not occupe:
                threading.Thread(target=_traiter, args=(msg,), daemon=True).start()
            self._envoyer_json({"ok": bool(msg and not occupe)})
        elif self.path == "/api/valider":
            data = self._lire_json()
            _CONF["resultat"] = bool(data.get("ok"))
            if _CONF["event"]:
                _CONF["event"].set()
            self._envoyer_json({"ok": True})
        elif self.path == "/api/nouvelle":
            if AGENT is not None:
                AGENT.reinitialiser()
            with _LOCK:
                ETAT["timeline"] = []
            self._envoyer_json({"ok": True})
        else:
            self.send_response(404)
            self.end_headers()


PAGE = r"""<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1">
<title>HARNAI</title>
<style>
  :root{
    --nuit1:#070b18; --nuit2:#0e1733; --nuit3:#0a1126;
    --bleu:#3b6ef6; --bleu2:#5b8cff; --blanc:#f5f8ff;
    --txt:#eaf0ff; --muet:#93a4cc; --bord:rgba(255,255,255,.09);
  }
  *{box-sizing:border-box; -webkit-font-smoothing:antialiased;}
  html,body{height:100%; margin:0;}
  body{
    font-family:-apple-system,"SF Pro Text","SF Pro Display","Segoe UI",system-ui,sans-serif;
    color:var(--txt);
    background:
      radial-gradient(1200px 600px at 80% -10%, rgba(59,110,246,.18), transparent 60%),
      radial-gradient(900px 500px at -10% 110%, rgba(91,140,255,.12), transparent 55%),
      linear-gradient(160deg, var(--nuit1), var(--nuit2) 55%, var(--nuit3));
    background-attachment:fixed;
  }
  .app{max-width:880px; margin:0 auto; height:100dvh; display:flex; flex-direction:column;}
  header{
    display:flex; align-items:center; gap:12px; padding:14px 18px;
    background:rgba(10,16,34,.6); backdrop-filter:blur(18px) saturate(140%);
    border-bottom:1px solid var(--bord); position:sticky; top:0; z-index:5;
  }
  .logo{width:30px;height:30px;border-radius:9px;
    background:linear-gradient(145deg,var(--bleu),var(--bleu2));
    box-shadow:0 4px 14px rgba(59,110,246,.5); flex:0 0 auto;
    display:flex;align-items:center;justify-content:center;font-weight:700;color:#fff;font-size:15px;}
  .titres{flex:1; min-width:0;}
  .titre{font-weight:650; font-size:16px; letter-spacing:.2px;}
  .sous{font-size:11.5px; color:var(--muet); white-space:nowrap; overflow:hidden; text-overflow:ellipsis;}
  .btn-neuf{
    border:1px solid var(--bord); background:rgba(255,255,255,.05); color:var(--txt);
    padding:8px 14px; border-radius:999px; font-size:13px; cursor:pointer; transition:.18s;
  }
  .btn-neuf:hover{background:rgba(255,255,255,.12); transform:translateY(-1px);}
  .btn-neuf:active{transform:scale(.96);}

  #chat{flex:1; overflow-y:auto; padding:22px 18px 8px; scroll-behavior:smooth;}
  #chat::-webkit-scrollbar{width:8px;} #chat::-webkit-scrollbar-thumb{background:rgba(255,255,255,.12);border-radius:8px;}
  .rang{display:flex; margin:7px 0;}
  .rang.user{justify-content:flex-end;}
  .rang.assistant{justify-content:flex-start;}
  .msg{
    max-width:78%; padding:11px 15px; border-radius:20px; font-size:14.5px; line-height:1.5;
    white-space:pre-wrap; word-wrap:break-word; animation:pop .28s cubic-bezier(.2,.9,.3,1.2);
    box-shadow:0 2px 10px rgba(0,0,0,.25);
  }
  .user .msg{
    background:linear-gradient(145deg,var(--bleu),var(--bleu2)); color:#fff;
    border-bottom-right-radius:7px;
  }
  .assistant .msg{
    background:rgba(255,255,255,.07); border:1px solid var(--bord); color:var(--txt);
    border-bottom-left-radius:7px; backdrop-filter:blur(6px);
  }
  .etape{display:flex; justify-content:center; margin:6px 0;}
  .etape span{
    font-size:11.5px; color:var(--muet); background:rgba(255,255,255,.045);
    border:1px solid var(--bord); padding:4px 12px; border-radius:999px;
    font-family:ui-monospace,"SF Mono",Consolas,monospace; animation:pop .25s ease;
    display:flex; align-items:center; gap:7px; max-width:85%;
  }
  .etape span::before{content:""; width:7px;height:7px;border-radius:50%;
    background:var(--bleu2); box-shadow:0 0 8px var(--bleu2); animation:pulse 1.2s infinite;}

  .frappe .msg{display:flex; gap:5px; align-items:center; padding:14px 16px;}
  .pt{width:8px;height:8px;border-radius:50%;background:var(--muet); animation:bounce 1.3s infinite;}
  .pt:nth-child(2){animation-delay:.18s;} .pt:nth-child(3){animation-delay:.36s;}

  .barre{
    padding:12px 16px calc(12px + env(safe-area-inset-bottom));
    background:rgba(10,16,34,.6); backdrop-filter:blur(18px); border-top:1px solid var(--bord);
  }
  .saisie{display:flex; align-items:flex-end; gap:10px; max-width:880px; margin:0 auto;}
  textarea{
    flex:1; resize:none; max-height:140px; min-height:46px; padding:12px 16px;
    border-radius:23px; border:1px solid var(--bord); background:rgba(255,255,255,.06);
    color:var(--txt); font:inherit; font-size:14.5px; outline:none; transition:.18s;
  }
  textarea:focus{border-color:var(--bleu); background:rgba(255,255,255,.09);
    box-shadow:0 0 0 4px rgba(59,110,246,.18);}
  textarea::placeholder{color:var(--muet);}
  .envoyer{
    width:46px;height:46px;border-radius:50%;border:none;cursor:pointer;flex:0 0 auto;
    background:linear-gradient(145deg,var(--bleu),var(--bleu2));color:#fff;font-size:20px;
    box-shadow:0 5px 16px rgba(59,110,246,.5); transition:.16s; display:flex;align-items:center;justify-content:center;
  }
  .envoyer:hover{transform:translateY(-2px) scale(1.04);}
  .envoyer:active{transform:scale(.9);}
  .envoyer:disabled{opacity:.4; cursor:default; transform:none; box-shadow:none;}

  .overlay{
    position:fixed; inset:0; background:rgba(4,8,20,.55); backdrop-filter:blur(8px);
    display:none; align-items:center; justify-content:center; z-index:20; animation:fondu .2s ease;
  }
  .overlay.on{display:flex;}
  .carte{
    width:min(420px,90vw); background:linear-gradient(160deg,#11193a,#0c1330);
    border:1px solid var(--bord); border-radius:22px; padding:22px; text-align:center;
    box-shadow:0 20px 60px rgba(0,0,0,.5); animation:monte .28s cubic-bezier(.2,.9,.3,1.2);
  }
  .carte h3{margin:0 0 6px; font-size:17px;}
  .carte p{margin:0 0 6px; color:var(--muet); font-size:13px;}
  .carte .det{font-family:ui-monospace,Consolas,monospace; font-size:12.5px; color:#cdd9ff;
    background:rgba(0,0,0,.3); border:1px solid var(--bord); border-radius:12px; padding:10px;
    margin:10px 0 18px; word-break:break-all; max-height:140px; overflow:auto;}
  .actions{display:flex; gap:10px;}
  .actions button{flex:1; padding:12px; border-radius:14px; border:none; font-size:15px;
    font-weight:600; cursor:pointer; transition:.15s;}
  .refuser{background:rgba(255,255,255,.08); color:var(--txt); border:1px solid var(--bord)!important;}
  .autoriser{background:linear-gradient(145deg,var(--bleu),var(--bleu2)); color:#fff;}
  .actions button:active{transform:scale(.96);}

  @keyframes pop{from{opacity:0; transform:translateY(10px) scale(.98);} to{opacity:1; transform:none;}}
  @keyframes bounce{0%,60%,100%{transform:translateY(0); opacity:.5;} 30%{transform:translateY(-6px); opacity:1;}}
  @keyframes pulse{0%,100%{opacity:1;} 50%{opacity:.35;}}
  @keyframes fondu{from{opacity:0;} to{opacity:1;}}
  @keyframes monte{from{opacity:0; transform:translateY(24px) scale(.96);} to{opacity:1; transform:none;}}
</style>
</head>
<body>
<div class="app">
  <header>
    <div class="logo">H</div>
    <div class="titres">
      <div class="titre">HARNAI</div>
      <div class="sous" id="statut">connexion...</div>
    </div>
    <button class="btn-neuf" onclick="nouvelle()">Nouvelle</button>
  </header>
  <div id="chat"></div>
  <div class="barre">
    <div class="saisie">
      <textarea id="saisie" rows="1" placeholder="Votre demande..."></textarea>
      <button class="envoyer" id="btn" onclick="envoyer()">&#8593;</button>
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
let rendus=0, pendingActif=false;

function esc(s){const d=document.createElement('div'); d.textContent=s; return d.innerHTML;}
function enBas(){chat.scrollTop=chat.scrollHeight;}

function rendre(item){
  if(item.role==='etape'){
    const w=document.createElement('div'); w.className='etape';
    w.innerHTML='<span>'+esc(item.texte)+'</span>'; chat.appendChild(w);
  }else{
    const r=document.createElement('div'); r.className='rang '+item.role;
    const m=document.createElement('div'); m.className='msg'; m.textContent=item.texte;
    r.appendChild(m); chat.appendChild(r);
  }
  enBas();
}
function majFrappe(on){
  let f=document.getElementById('frappe');
  if(on && !f){
    const r=document.createElement('div'); r.className='rang assistant frappe'; r.id='frappe';
    r.innerHTML='<div class="msg"><div class="pt"></div><div class="pt"></div><div class="pt"></div></div>';
    chat.appendChild(r); enBas();
  }else if(!on && f){ f.remove(); }
}

async function poll(){
  try{
    const e=await (await fetch('/api/etat')).json();
    statut.textContent=e.statut||'';
    for(let i=rendus;i<e.timeline.length;i++) rendre(e.timeline[i]);
    rendus=e.timeline.length;
    majFrappe(e.occupe && !e.pending);
    btn.disabled=e.occupe;
    if(e.pending && !pendingActif){
      pendingActif=true; detail.textContent=e.pending.nom+'  —  '+e.pending.detail;
      overlay.classList.add('on');
    }else if(!e.pending && pendingActif){
      pendingActif=false; overlay.classList.remove('on');
    }
  }catch(err){ statut.textContent='serveur injoignable...'; }
}
setInterval(poll, 400); poll();

async function envoyer(){
  const msg=saisie.value.trim(); if(!msg) return;
  saisie.value=''; saisie.style.height='auto';
  await fetch('/api/envoyer',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({message:msg})});
  poll();
}
async function valider(ok){
  overlay.classList.remove('on'); pendingActif=false;
  await fetch('/api/valider',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({ok:ok})});
}
async function nouvelle(){
  await fetch('/api/nouvelle',{method:'POST'});
  chat.innerHTML=''; rendus=0;
}
saisie.addEventListener('keydown',e=>{
  if(e.key==='Enter' && !e.shiftKey){ e.preventDefault(); envoyer(); }
});
saisie.addEventListener('input',()=>{ saisie.style.height='auto';
  saisie.style.height=Math.min(saisie.scrollHeight,140)+'px'; });
</script>
</body>
</html>"""


def main():
    global MODELE
    cfg = charger()
    MODELE = cfg["modele"]
    threading.Thread(target=_init_agent, args=(cfg,), daemon=True).start()
    port = 0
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
    print(f"HARNAI (interface web) : {url}")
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
