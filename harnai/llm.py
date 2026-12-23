"""Client minimal pour le serveur Ollama (endpoint /api/chat).

Robustesse : keep_alive (le modele reste charge entre les tours) et reessais
automatiques sur les erreurs transitoires de chargement (HTTP 500
"apply-template / dial tcp", connexions coupees), frequentes quand un gros
modele se (re)charge sur une machine modeste.
"""
import json
import time
import urllib.error
import urllib.request

# Fragments typiques d'une erreur transitoire pendant le (re)chargement du modele.
_TRANSITOIRE = (
    "apply-template", "dial tcp", "did not properly respond", "forcibly closed",
    "10054", "10061", "connection reset", "EOF", "timeout", "load", "500",
)


class ErreurOllama(RuntimeError):
    pass


def _est_transitoire(message):
    m = message.lower()
    return any(frag.lower() in m for frag in _TRANSITOIRE)


class ClientOllama:
    def __init__(self, url, modele, temperature=0.2, num_ctx=4096, num_predict=512,
                 keep_alive="30m", reessais=3, reessai_pause=6, on_reessai=None):
        self.url = url.rstrip("/")
        self.modele = modele
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self.keep_alive = keep_alive
        self.reessais = reessais
        self.reessai_pause = reessai_pause
        self.on_reessai = on_reessai or (lambda essai, err: None)

    def _poster(self, route, charge, timeout):
        data = json.dumps(charge).encode("utf-8")
        req = urllib.request.Request(
            self.url + route, data=data,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            corps = e.read().decode("utf-8", "replace")
            raise ErreurOllama(f"HTTP {e.code} sur {route} : {corps}") from e
        except urllib.error.URLError as e:
            raise ErreurOllama(
                f"Serveur Ollama injoignable sur {self.url} ({e.reason}). "
                "Lancez l'application Ollama puis reessayez."
            ) from e
        except (ConnectionError, OSError) as e:
            raise ErreurOllama(f"Erreur reseau vers {self.url} : {e}") from e

    def _poster_resilient(self, route, charge, timeout):
        """_poster avec reessais sur erreurs transitoires de chargement."""
        derniere = None
        for essai in range(self.reessais + 1):
            try:
                return self._poster(route, charge, timeout)
            except ErreurOllama as e:
                derniere = e
                if essai < self.reessais and _est_transitoire(str(e)):
                    self.on_reessai(essai + 1, e)
                    time.sleep(self.reessai_pause)
                    continue
                raise
        raise derniere  # pragma: no cover

    def modeles_installes(self, timeout=10):
        try:
            with urllib.request.urlopen(self.url + "/api/tags", timeout=timeout) as r:
                d = json.loads(r.read().decode("utf-8"))
            return [m["name"] for m in d.get("models", [])]
        except (urllib.error.URLError, urllib.error.HTTPError, OSError) as e:
            raise ErreurOllama(
                f"Serveur Ollama injoignable sur {self.url} ({e}). "
                "Lancez l'application Ollama."
            ) from e

    def chat(self, messages, timeout=600, json_mode=False):
        """Un echange non-stream. Renvoie le texte de la reponse."""
        charge = {
            "model": self.modele,
            "messages": messages,
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx,
                        "num_predict": self.num_predict},
        }
        if json_mode:
            charge["format"] = "json"
        d = self._poster_resilient("/api/chat", charge, timeout)
        return d.get("message", {}).get("content", "")

    def precharger(self, timeout=300):
        """Charge le modele en memoire (avec reessais). True si pret, False sinon."""
        charge = {
            "model": self.modele,
            "messages": [{"role": "user", "content": "ok"}],
            "stream": False,
            "keep_alive": self.keep_alive,
            "options": {"temperature": 0.0, "num_ctx": self.num_ctx, "num_predict": 1},
        }
        try:
            self._poster_resilient("/api/chat", charge, timeout)
            return True
        except ErreurOllama:
            return False
