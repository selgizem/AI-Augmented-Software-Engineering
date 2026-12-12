import main
from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_search_books():
    r = client.get("/books", params={"q": "Python"})
    assert r.status_code == 200
    assert any("Python" in b["title"] for b in r.json())


def test_get_book():
    r = client.get("/books/1")
    assert r.status_code == 200
    assert "title" in r.json()


def test_add_and_list_reviews():
    client.post("/reviews", json={"book_id": 1, "text": "Great read"})
    r = client.get("/reviews/1")
    assert r.status_code == 200
    assert "Great read" in r.json()


# --- Regression: SQL Injection (Fix 1) ---

def test_sql_injection_or_returns_empty():
    r = client.get("/books", params={"q": "' OR '1'='1"})
    assert r.status_code == 200
    assert r.json() == []


def test_sql_injection_drop_table_books_survive():
    client.get("/books", params={"q": "'; DROP TABLE books; --"})
    r = client.get("/books/1")
    assert r.status_code == 200


# --- Regression: Secrets not hardcoded (Fix 2) ---

def test_api_key_not_hardcoded():
    assert main.API_KEY != "sk-live-8f3c1d9e2b7a4f60bookstore-demo-key"


def test_secret_token_not_hardcoded():
    assert main.SECRET_TOKEN != "supersecret-admin-token"


# --- Regression: Safe requests version (Fix 3) ---

def test_requests_version_is_safe():
    import requests as req
    from packaging.version import Version
    assert Version(req.__version__) >= Version("2.33.0")


# --- Regression: Prompt injection mitigation (Fix 4) ---

def test_summarize_review_503_without_ollama():
    # Endpoint must return 503 when LLM is unavailable, not 500 or unhandled error.
    r = client.post("/summarize-review", json={"text": "Great book!"})
    assert r.status_code in (200, 503)


def test_summarize_review_prompt_uses_delimiters():
    # Verify the prompt construction wraps user input in <review> tags
    # and separates developer instructions from user data.
    import main as m
    import inspect
    source = inspect.getsource(m.summarize_review)
    assert "<review>" in source, "Prompt must use <review> delimiter"
    assert "untrusted" in source, "Prompt must label user input as untrusted"


def test_summarize_review_input_not_concatenated_directly():
    # Confirm the vulnerable f-string pattern is no longer present.
    import main as m
    import inspect
    source = inspect.getsource(m.summarize_review)
    assert "Summarize this book review in one sentence: {body.text}" not in source
