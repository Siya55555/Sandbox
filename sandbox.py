import ast
import os
import pathlib
import sys
import time
from typing import Any, Dict, List

# Configuration of safe execution.
SAFE_EVAL_NAMES: Dict[str, Any] = {
    "abs": abs,
    "min": min,
    "max": max,
    "sum": sum,
    "len": len,
    "round": round,
    "pow": pow,
}

MAX_EXPRESSION_NODES = 80
MAX_SCRIPT_LINES = 30
SCRIPT_TIMEOUT_SECONDS = 2.0
STORAGE_DIR = pathlib.Path("sandbox_storage").resolve()
ALLOWED_COMMANDS = {"EVAL", "READ", "WRITE", "LIST", "STATUS", "HELP"}


class SandboxError(Exception):
    pass


class UnsafeInputError(SandboxError):
    pass


class ResourceLimitError(SandboxError):
    pass


def ensure_storage_directory() -> None:
    STORAGE_DIR.mkdir(parents=True, exist_ok=True)


def normalize_input_text(text: str) -> str:
    return text.strip()


def node_is_safe(node: ast.AST) -> bool:
    allowed = (
        ast.Expression,
        ast.BinOp,
        ast.UnaryOp,
        ast.BoolOp,
        ast.Compare,
        ast.IfExp,
        ast.Dict,
        ast.Set,
        ast.List,
        ast.Tuple,
        ast.Constant,
        ast.Name,
        ast.Load,
        ast.Call,
        ast.Subscript,
        ast.Slice,
        ast.Index,
        ast.Add,
        ast.Sub,
        ast.Mult,
        ast.Div,
        ast.FloorDiv,
        ast.Mod,
        ast.Pow,
        ast.UAdd,
        ast.USub,
        ast.And,
        ast.Or,
        ast.Not,
        ast.Eq,
        ast.NotEq,
        ast.Lt,
        ast.LtE,
        ast.Gt,
        ast.GtE,
        ast.Is,
        ast.IsNot,
        ast.In,
        ast.NotIn,
    )
    if isinstance(node, ast.Call):
        # only allow calls to explicit safe functions
        return isinstance(node.func, ast.Name) and node.func.id in SAFE_EVAL_NAMES
    if isinstance(node, ast.Name):
        return node.id in SAFE_EVAL_NAMES or node.id in {"True", "False", "None"}
    return isinstance(node, allowed)


def validate_ast(tree: ast.AST) -> None:
    node_count = 0
    for node in ast.walk(tree):
        node_count += 1
        if node_count > MAX_EXPRESSION_NODES:
            raise ResourceLimitError("Expression is too large or complex.")
        if not node_is_safe(node):
            raise UnsafeInputError(f"Disallowed AST node: {type(node).__name__}")
        if isinstance(node, ast.Attribute):
            raise UnsafeInputError("Attribute access is prohibited.")
        if isinstance(node, ast.Name) and node.id.startswith("__"):
            raise UnsafeInputError("Access to special identifiers is prohibited.")


def safe_evaluate_expression(expression: str) -> Any:
    expression = normalize_input_text(expression)
    if not expression:
        raise UnsafeInputError("Empty expression is not allowed.")
    try:
        tree = ast.parse(expression, mode="eval")
    except SyntaxError as exc:
        raise UnsafeInputError(f"Syntax error in expression: {exc.msg}")
    validate_ast(tree)
    compiled = compile(tree, "<sandbox>", "eval")
    return eval(compiled, {"__builtins__": None}, SAFE_EVAL_NAMES)


def sanitize_relative_path(token: str) -> pathlib.Path:
    if not token:
        raise UnsafeInputError("Filename cannot be empty.")
    if os.path.isabs(token):
        raise UnsafeInputError("Absolute paths are not permitted.")
    if ".." in pathlib.Path(token).parts:
        raise UnsafeInputError("Relative path traversal is prohibited.")
    resolved = (STORAGE_DIR / token).resolve()
    if STORAGE_DIR not in resolved.parents and resolved != STORAGE_DIR:
        raise UnsafeInputError("Path escapes the secure sandbox storage.")
    return resolved


class SecureSandbox:
    def __init__(self) -> None:
        ensure_storage_directory()

    def handle_input(self, raw_text: str) -> Dict[str, Any]:
        raw_text = raw_text.strip()
        if not raw_text:
            raise UnsafeInputError("No input was provided.")
        prefix, payload = self._detect_input_type(raw_text)
        if prefix == "EXPR":
            return self.evaluate_expression(payload)
        if prefix == "CMD":
            return self.process_command(payload)
        if prefix == "SCRIPT":
            return self.execute_script(payload)
        raise UnsafeInputError("Unknown input type.")

    def _detect_input_type(self, raw_text: str) -> tuple[str, str]:
        lower = raw_text.lower()
        if lower.startswith("expr:"):
            return "EXPR", raw_text[5:]
        if lower.startswith("cmd:"):
            return "CMD", raw_text[4:]
        if lower.startswith("script:"):
            return "SCRIPT", raw_text[7:]
        if "\n" in raw_text:
            return "SCRIPT", raw_text
        # Default to expression for single-line inputs.
        return "EXPR", raw_text

    def evaluate_expression(self, expression: str) -> Dict[str, Any]:
        result = safe_evaluate_expression(expression)
        return {
            "status": "accepted",
            "type": "expression",
            "message": "Expression evaluated successfully.",
            "result": result,
        }

    def process_command(self, command_text: str) -> Dict[str, Any]:
        command_text = normalize_input_text(command_text)
        if not command_text:
            raise UnsafeInputError("Empty command is not allowed.")
        tokens = command_text.split(maxsplit=1)
        command = tokens[0].upper()
        if command not in ALLOWED_COMMANDS:
            raise UnsafeInputError(f"Command '{command}' is prohibited.")
        payload = tokens[1] if len(tokens) > 1 else ""
        if command == "HELP":
            return {
                "status": "accepted",
                "type": "command",
                "message": "Available commands: HELP, STATUS, LIST, READ, WRITE, EVAL.",
            }
        if command == "STATUS":
            return self._command_status()
        if command == "LIST":
            return self._command_list(payload)
        if command == "READ":
            return self._command_read(payload)
        if command == "WRITE":
            return self._command_write(payload)
        if command == "EVAL":
            return self.evaluate_expression(payload)
        raise UnsafeInputError(f"Unsupported command: {command}")

    def execute_script(self, script_text: str) -> Dict[str, Any]:
        lines = [line.strip() for line in script_text.splitlines() if line.strip()]
        if not lines:
            raise UnsafeInputError("Script cannot be empty.")
        if len(lines) > MAX_SCRIPT_LINES:
            raise ResourceLimitError(f"Script exceeds the maximum of {MAX_SCRIPT_LINES} lines.")
        start = time.monotonic()
        results: List[Dict[str, Any]] = []
        for index, line in enumerate(lines, start=1):
            elapsed = time.monotonic() - start
            if elapsed > SCRIPT_TIMEOUT_SECONDS:
                raise ResourceLimitError("Script execution time exceeded permitted limit.")
            if line.lower().startswith("cmd:"):
                line = line[4:].strip()
            result = self.process_command(line)
            results.append({"line": index, "command": line, "result": result})
        return {
            "status": "accepted",
            "type": "script",
            "message": "Script executed under sandbox restrictions.",
            "steps": results,
        }

    def _command_status(self) -> Dict[str, Any]:
        return {
            "status": "accepted",
            "type": "command",
            "message": "Sandbox status is nominal.",
            "details": {
                "storage_directory": str(STORAGE_DIR),
                "max_expression_nodes": MAX_EXPRESSION_NODES,
                "max_script_lines": MAX_SCRIPT_LINES,
                "script_timeout_seconds": SCRIPT_TIMEOUT_SECONDS,
                "allowed_commands": sorted(ALLOWED_COMMANDS),
            },
        }

    def _command_list(self, payload: str) -> Dict[str, Any]:
        target = STORAGE_DIR
        if payload:
            target = sanitize_relative_path(payload)
            if not target.exists():
                raise UnsafeInputError("Requested path does not exist inside the sandbox.")
        if not target.is_dir():
            raise UnsafeInputError("LIST target must be a directory inside the sandbox.")
        entries = [entry.name for entry in target.iterdir()]
        return {
            "status": "accepted",
            "type": "command",
            "message": "Directory listing completed.",
            "entries": sorted(entries),
        }

    def _command_read(self, payload: str) -> Dict[str, Any]:
        filename = normalize_input_text(payload)
        path = sanitize_relative_path(filename)
        if not path.exists() or not path.is_file():
            raise UnsafeInputError("Requested file is not available in sandbox storage.")
        if path.stat().st_size > 10_000:
            raise ResourceLimitError("Requested file is too large to read in sandbox mode.")
        content = path.read_text(encoding="utf-8")
        return {
            "status": "accepted",
            "type": "command",
            "message": "Read file from sandbox storage.",
            "path": str(path.relative_to(STORAGE_DIR)),
            "content": content,
        }

    def _command_write(self, payload: str) -> Dict[str, Any]:
        parts = payload.split(maxsplit=1)
        if len(parts) != 2:
            raise UnsafeInputError("WRITE requires a filename and text payload.")
        filename, text = parts
        path = sanitize_relative_path(filename)
        if len(text) > 2_000:
            raise ResourceLimitError("Write payload exceeds permitted length.")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return {
            "status": "accepted",
            "type": "command",
            "message": "Wrote file inside sandbox storage.",
            "path": str(path.relative_to(STORAGE_DIR)),
        }


def format_response(response: Dict[str, Any]) -> str:
    import json

    return json.dumps(response, indent=2)


def main() -> None:
    parser = argparse.ArgumentParser(description="Secure sandbox for untrusted user input.")
    parser.add_argument("--input", "-i", help="One-line input string to process.")
    parser.add_argument("--file", "-f", help="Path to a file containing script or input text.")
    args = parser.parse_args()

    sandbox = SecureSandbox()

    if args.input:
        user_text = args.input
    elif args.file:
        user_text = pathlib.Path(args.file).read_text(encoding="utf-8")
    else:
        print("Secure sandbox started. Type 'exit' or 'quit' to stop.")
        while True:
            try:
                user_text = input("sandbox> ")
            except EOFError:
                break
            if user_text.strip().lower() in {"exit", "quit"}:
                break
            if not user_text.strip():
                continue
            try:
                response = sandbox.handle_input(user_text)
            except SandboxError as exc:
                print(format_response({"status": "rejected", "message": str(exc)}))
            else:
                print(format_response(response))
        return

    try:
        response = sandbox.handle_input(user_text)
    except SandboxError as exc:
        print(format_response({"status": "rejected", "message": str(exc)}))
        sys.exit(1)
    print(format_response(response))


if __name__ == "__main__":
    import argparse

    main()
