"""A secret pasted by mistake. No model needed."""
from _common import Example

from secure_agent.sanitizer import Vault

example = Example()
platform = example.offline_platform()
inputs = {
    "password and token": "Deploy failed, I used password=hunter2hunter2 and Bearer abcdef123456789",
    "private key": "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----",
}

example.title("Secrets are removed for good, a private key blocks the whole message")
for name, text in inputs.items():
    d = platform.gateway.input_guardrail.evaluate(text, Vault())
    print(f"\n[{name}]  action={d.action.value}  class={d.data_class.name}")
    print("  reasons      :", d.reasons)
    print("  model gets   :", repr(d.sanitized_text) if d.sanitized_text else "nothing, the message is blocked")
