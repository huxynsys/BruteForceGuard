import os

import requests
from dotenv import load_dotenv


load_dotenv()

API_URL = os.getenv(
    "BFG_API_URL",
    "http://localhost:8000/api/v1/events",
)


INGEST_TOKEN = os.getenv("BFG_INGEST_TOKEN", "")


def send_event(event: dict):
    # Required when the server sets INGEST_API_TOKENS (any host others can reach).
    headers = {"Authorization": f"Bearer {INGEST_TOKEN}"} if INGEST_TOKEN else {}
    response = requests.post(
        API_URL,
        json=event,
        headers=headers,
        timeout=10,
    )

    if response.status_code >= 400:
        raise RuntimeError(
            f"API rejected event: "
            f"{response.status_code} "
            f"{response.text}"
        )

    return response.json()