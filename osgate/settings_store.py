"""Safe, allowlisted, persisted operational parameters (never credentials)."""
EDITABLE = {
    'health_check_interval': (float, 1, 300),
    'health_check_timeout': (float, 0.5, 60),
    'health_failure_threshold': (int, 1, 20),
    'health_success_threshold': (int, 1, 20),
    'ssh_reconnect_initial_delay': (float, 0.2, 60),
    'ssh_reconnect_max_delay': (float, 1, 600),
    'ssh_banner_proxy_enabled': (bool, None, None),
    'socks_max_connections': (int, 1, 200000),
    'socks_idle_timeout': (float, 10, 86400),
    'traffic_retention_days': (int, 1, 365),
}

def _parse_bool(value):
    if isinstance(value, bool):
        return value
    normalized = str(value).strip().lower()
    if normalized in ('1', 'true', 'yes', 'on'):
        return True
    if normalized in ('0', 'false', 'no', 'off', ''):
        return False
    raise ValueError('Invalid boolean setting')


def validate_operational_values(raw):
    values = {}
    for name, (typ, low, high) in EDITABLE.items():
        if typ is bool:
            # Unchecked HTML checkboxes are omitted from submitted form data.
            values[name] = _parse_bool(raw.get(name, False))
            continue
        if name not in raw:
            raise ValueError('Missing operational setting')
        value = typ(raw[name])
        if not low <= value <= high:
            raise ValueError('Invalid operational value')
        values[name] = value
    if values['ssh_reconnect_max_delay'] < values['ssh_reconnect_initial_delay']:
        raise ValueError('Reconnect max < initial')
    return values

def load_runtime_settings(db, cfg):
    for name, (typ, low, high) in EDITABLE.items():
        raw = db.get_setting(name)
        if not raw:
            continue
        try:
            value = _parse_bool(raw) if typ is bool else typ(raw)
        except (TypeError, ValueError):
            continue
        if typ is bool or low <= value <= high:
            setattr(cfg, name, value)

def persist_runtime_settings(db, cfg, raw):
    values = validate_operational_values(raw)
    for name, value in values.items():
        stored = str(value).lower() if isinstance(value, bool) else str(value)
        db.set_setting(name, stored)
        setattr(cfg, name, value)
    return values
