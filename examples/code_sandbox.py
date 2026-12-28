"""Agent-written code in the sandbox. No model needed."""
from _common import Example

from secure_agent.sandbox import Sandbox

example = Example()
sandbox = Sandbox()
example.title("Safe code runs, dangerous code is rejected before it executes")
print("print(2 + 2)  :", sandbox.run("print(2 + 2)").stdout.strip())
print("import socket :", sandbox.run("import socket").violations)
