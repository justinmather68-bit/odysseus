"""Security tests for /api/auth/settings secret scrubbing.

The /settings endpoint is auth-exempt (the frontend + the pre-login page read it
for keybinds / TTS prefs), so non-admin and unauthenticated callers receive a
*scrubbed* copy. Secrets must never leak to them — this is load-bearing when the
app is reachable over a Cloudflare tunnel / reverse proxy. These pin the scrub:
deep (nested), broad secret-key coverage, and no collateral damage to real prefs.
"""
import os
import tempfile

# auth_routes pulls in the DB layer at import; point it at a throwaway sqlite DB
# so the import succeeds without the app's real data dir.
_tmp = tempfile.mkdtemp()
os.environ.setdefault("ODYSSEUS_DATA_DIR", _tmp)
os.environ.setdefault("DATA_DIR", _tmp)
os.environ.setdefault("DATABASE_URL", "sqlite:///" + os.path.join(_tmp, "t.db"))

from routes.auth_routes import _scrub_settings, _is_secret_key  # noqa: E402


def test_top_level_secrets_blanked():
    out = _scrub_settings({"search_api_key": "S", "openai_api_key": "K", "smtp_password": "P"})
    assert out["search_api_key"] == "" and out["openai_api_key"] == "" and out["smtp_password"] == ""


def test_broadened_patterns_blanked():
    s = {"smtp_pass": "a", "db_pwd": "b", "oauth_client_secret": "c",
         "gh_access_token": "d", "refresh_token": "e", "x_credential": "f", "z_apikey": "g"}
    out = _scrub_settings(s)
    assert all(out[k] == "" for k in s), out


def test_nested_secret_blanked():
    out = _scrub_settings({"email_account": {"host": "imap", "smtp_password": "NESTED"}})
    assert out["email_account"]["host"] == "imap"        # non-secret preserved
    assert out["email_account"]["smtp_password"] == ""   # nested secret blanked


def test_secret_in_list_of_dicts_blanked():
    out = _scrub_settings({"providers": [{"name": "a", "api_key": "P1"},
                                         {"name": "b", "access_token": "T2"}]})
    assert out["providers"][0]["name"] == "a"
    assert out["providers"][0]["api_key"] == ""
    assert out["providers"][1]["access_token"] == ""


def test_non_secret_keys_preserved():
    s = {"keybinds": {"send": "Enter"}, "theme": "dark", "image_model": "x",
         "default_endpoint_id": "ep1", "search_result_count": 5, "tts_enabled": True}
    assert _scrub_settings(s) == s  # untouched


def test_google_pse_cx_is_public():
    assert _is_secret_key("google_pse_cx") is False
    assert _scrub_settings({"google_pse_cx": "cx123"})["google_pse_cx"] == "cx123"


def test_empty_and_nonstring_secret_values_untouched():
    out = _scrub_settings({"api_key": "", "feature_key": 7, "x_token": None})
    assert out["api_key"] == ""     # already empty
    assert out["feature_key"] == 7  # int not blanked (string-only)
    assert out["x_token"] is None   # None not blanked


def test_exact_name_matches():
    out = _scrub_settings({"password": "p", "token": "t", "secret": "s", "apikey": "a", "key": "k"})
    assert all(v == "" for v in out.values()), out
