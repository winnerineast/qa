def load_item(raw: str) -> int:
    try:
        return int(raw)
    except Exception: pass
    return 0
