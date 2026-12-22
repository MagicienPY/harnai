"""Client minimal pour le serveur Ollama (endpoint /api/chat)."""
import json
import urllib.error
import urllib.request


class ErreurOllama(RuntimeError):
    pass


class ClientOllama:
    def __init__(self, url, modele, temperature=0.2, num_ctx=4096, num_predict=512):
        self.url = url.rstrip("/")
        self.modele = modele
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.num_predict = num_predict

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
            "options": {"temperature": self.temperature, "num_ctx": self.num_ctx,
                        "num_predict": self.num_predict},
        }
        if json_mode:
            charge["format"] = "json"
        d = self._poster("/api/chat", charge, timeout)
        return d.get("message", {}).get("content", "")
