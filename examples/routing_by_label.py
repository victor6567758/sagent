"""Public versus sensitive routing by labels. No model needed."""
from _common import Example

from secure_agent import DataClass, ResourceLabels
from secure_agent.sanitizer import Vault

example = Example()
platform = example.offline_platform()
page = "The office is open from 9 to 17 on weekdays. Summarise this page."
cases = {
    "public page, owner allows external": ResourceLabels(data_class=DataClass.D0_PUBLIC, external_ai_allowed=True),
    "public page, owner did not allow it": ResourceLabels(data_class=DataClass.D0_PUBLIC),
    "page marked ai_allowed=False": ResourceLabels(ai_allowed=False),
}

example.title("The same text, three labels, three outcomes")
for name, labels in cases.items():
    d = platform.gateway.input_guardrail.evaluate(page, Vault(), labels)
    print(f"{name:40} -> action={d.action.value:8} route={d.route}")
