"""Personal data in a support ticket. No model needed."""
from _common import Example

from secure_agent.sanitizer import Vault

example = Example()
platform = example.offline_platform()
ticket = "Reply to alice@example.com, her card is 4111 1111 1111 1111, phone +1 555 123 4567"

example.title("What the model would receive, and what the user gets back")
vault = Vault()
decision = platform.gateway.input_guardrail.evaluate(ticket, vault)
print("original      :", ticket)
print("decision      :", decision.action.value, "| class", decision.data_class.name, "| route", decision.route)
print("model receives:", decision.sanitized_text)
print("user gets     :", vault.restore(decision.sanitized_text), "  (placeholders restored)")
