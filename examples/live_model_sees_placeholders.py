"""Live variant of personal_data.py. NEEDS Ollama (see chapter 8)."""
from _common import Example

example = Example()
platform = example.live_platform()
example.title("The request printed below is what Ollama really receives")
result = platform.gateway.complete(example.identity(), "user-1", [
    {"role": "system", "content": "You are a helpful assistant. Keep placeholders like [EMAIL_1] unchanged."},
    {"role": "user", "content": "Write one short sentence confirming we will email alice@example.com about "
                                "the invoice. Her card is 4111 1111 1111 1111."}])
print("\nuser finally gets:", result.text)
