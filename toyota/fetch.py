"""Legge i dati dell'auto da MyToyota e li salva cifrati in car.enc.json.

Il repo è pubblico: credenziali e chiave stanno nei Secrets di GitHub,
e il file salvato è leggibile solo da chi conosce TITAN_KEY (Titan sul telefono).
"""
import asyncio, base64, hashlib, json, os, sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from pytoyoda.client import MyT

OUT = Path(__file__).resolve().parent.parent / "car.enc.json"
ITER = 210_000


def key_for(secret: str, salt: bytes) -> bytes:
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(secret.encode())


def encrypt(data: dict, secret: str) -> dict:
    salt, iv = os.urandom(16), os.urandom(12)
    ct = AESGCM(key_for(secret, salt)).encrypt(iv, json.dumps(data, ensure_ascii=False).encode(), None)
    b = lambda x: base64.b64encode(x).decode()
    return {"v": 1, "iter": ITER, "salt": b(salt), "iv": b(iv), "ct": b(ct)}


def decrypt(env: dict, secret: str) -> dict:
    d = lambda x: base64.b64decode(x)
    pt = AESGCM(key_for(secret, d(env["salt"]))).decrypt(d(env["iv"]), d(env["ct"]), None)
    return json.loads(pt)


def safe(fn):
    try:
        return fn()
    except Exception:
        return None


async def read_car() -> dict:
    client = MyT(username=os.environ["TOYOTA_USERNAME"], password=os.environ["TOYOTA_PASSWORD"], use_metric=True)
    try:
        await client.login()
        cars = [c for c in await client.get_vehicles() if c]
        if not cars:
            raise SystemExit("Nessun veicolo nell'account MyToyota")
        car = cars[0]
        await car.update(only=["telemetry", "location"])
        dash, loc = car.dashboard, car.location
        ts = safe(lambda: loc.timestamp)
        trips = []
        try:  # ultimi viaggi con il punteggio di guida ibrida (0-100)
            for tr in await car.get_recent_trips(limit=5):
                end = safe(lambda: tr.end_time)
                trips.append({
                    "end": end.isoformat() if end else None,
                    "km": safe(lambda: round(tr.distance, 1)),
                    "score": safe(lambda: tr.score),
                    "acc": safe(lambda: tr.score_acceleration),
                    "brake": safe(lambda: tr.score_braking),
                    "speed": safe(lambda: tr.score_constant_speed),
                    "ev_km": safe(lambda: round(tr.ev_distance, 1)),
                    "l100": safe(lambda: round(tr.average_fuel_consumed, 1)),
                })
        except Exception as e:
            print("Viaggi non disponibili:", type(e).__name__)
        return {
            "trips": trips,
            "alias": safe(lambda: car.alias),
            "fuel_pct": safe(lambda: dash.fuel_level),
            "range_km": safe(lambda: dash.fuel_range) or safe(lambda: dash.range),
            "odometer_km": safe(lambda: dash.odometer),
            "battery_pct": safe(lambda: dash.battery_level),  # batteria ibrida: solo se la Aygo X la invia
            "lat": safe(lambda: loc.latitude),
            "lon": safe(lambda: loc.longitude),
            "loc_time": ts.isoformat() if ts else None,
        }
    finally:
        await client.aclose()


def main() -> None:
    secret = os.environ.get("TITAN_KEY", "")
    if not (secret and os.environ.get("TOYOTA_USERNAME") and os.environ.get("TOYOTA_PASSWORD")):
        print("Secrets non ancora impostati: niente da fare")
        return
    if len(secret) < 12:
        sys.exit("TITAN_KEY mancante o troppo corta (almeno 12 caratteri)")
    data = asyncio.run(read_car())
    prev = None
    if OUT.exists():
        try:
            prev = decrypt(json.loads(OUT.read_text()), secret)
        except Exception:
            prev = None  # chiave cambiata: riscrivo
    same = prev and {k: v for k, v in prev.items() if k != "updated"} == data
    if same:
        print("Dati invariati: niente commit")
        return
    data["updated"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    OUT.write_text(json.dumps(encrypt(data, secret)) + "\n")
    print(f"Aggiornato: carburante {data['fuel_pct']}%, autonomia {data['range_km']} km, km totali {data['odometer_km']}")


if __name__ == "__main__":
    main()
