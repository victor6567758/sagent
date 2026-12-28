"""The four sanitisation methods, reversible vs irreversible."""
from secure_agent.detectors import Detector
from secure_agent.sanitizer import Sanitizer, Vault


def sanitize(text: str, **kwargs):
    return Sanitizer(**kwargs).sanitize(text, Detector(name_hints=["Alice Example"]).find(text))


def test_four_methods_in_one_text():
    out = sanitize("Alice Example +1 555 123 4567 salary 350000 token=abcd1234efgh").text
    assert "[PERSON_1]" in out                      # pseudonymisation
    assert "**" in out                              # masking
    assert "[SENSITIVE_FINANCIAL_VALUE]" in out     # generalisation
    assert "[REMOVED_SECRET]" in out                # removal
    assert "350000" not in out and "abcd1234efgh" not in out


def test_masking_keeps_last_digits_and_separators():
    assert Sanitizer().mask_digits("4111 1111 1111 1234", "card") == "**** **** **** 1234"


def test_same_value_gets_same_placeholder():
    out = sanitize("a@x.io wrote to b@x.io and a@x.io").text
    assert out == "[EMAIL_1] wrote to [EMAIL_2] and [EMAIL_1]"


def test_reversible_roundtrip():
    vault = Vault()
    result = Sanitizer(vault).sanitize("mail a@x.io", Detector().find("mail a@x.io"))
    assert result.text == "mail [EMAIL_1]"
    assert vault.restore("reply to [EMAIL_1]") == "reply to a@x.io"


def test_irreversible_mode_stores_nothing():
    vault = Vault()
    Sanitizer(vault, reversible=False).sanitize("mail a@x.io", Detector().find("mail a@x.io"))
    assert vault.restore("[EMAIL_1]") == "[EMAIL_1]"
    assert len(vault) == 0


def test_secrets_are_never_restorable():
    vault = Vault()
    Sanitizer(vault).sanitize("password=hunter22", Detector().find("password=hunter22"))
    assert "hunter22" not in vault.restore("[REMOVED_SECRET]")
