# Secure Sandbox System

This repository implements a simple secure sandbox system for processing untrusted user input in the form of expressions, commands, and scripts.

## Files

- `sandbox.py`: main sandbox program and secure execution engine.
- `sandbox_storage/`: sandboxed data storage directory created automatically.

## Design Summary

The sandbox separates user input into three categories:

1. `EXPR:` expressions
2. `CMD:` commands
3. `SCRIPT:` multi-line command sequences

If the input has no explicit prefix and is single-line, it is treated as an expression. Multi-line input defaults to a script.

## Security Controls

The sandbox enforces the following security constraints:

- Expression evaluation uses Python `ast` parsing and a strict whitelist of safe AST node types.
- No attribute access, imports, builtins access, or arbitrary function calls are permitted.
- Only a fixed set of safe expression functions is allowed: `abs`, `min`, `max`, `sum`, `len`, `round`, `pow`.
- Script execution is limited to a maximum of 30 lines.
- Script execution is limited to 2 seconds total.
- File operations are restricted to a sandbox storage directory (`sandbox_storage/`).
- Absolute paths and `..` path traversal are prohibited.
- Command execution is limited to an internal allowlist:
  - `HELP`
  - `STATUS`
  - `LIST [path]`
  - `READ <filename>`
  - `WRITE <filename> <text>`
  - `EVAL <expression>`
- Large files and overly large write payloads are rejected.

## Unsafe Input Handling

The sandbox explicitly rejects unsafe inputs and returns structured feedback.

Examples of rejected operations:

- `eval("__import__('os').system('rm -rf /')")`
- `CMD: OPEN secret.txt`
- `CMD: READ ../passwd`
- `SCRIPT:` containing more than 30 lines or requiring more than 2 seconds
- expressions with function calls outside the safe whitelist
- expressions using attributes or special names like `__globals__`

Errors are returned as a JSON object with `status: rejected` and a descriptive `message`.

## How to Run

Run in interactive mode:

```powershell
python sandbox.py
```

Run a one-line expression:

```powershell
python sandbox.py --input "EXPR: 1 + 2 * 3"
```

Run a command:

```powershell
python sandbox.py --input "CMD: LIST"
```

Run a script from a file:

```powershell
python sandbox.py --file sample_script.txt
```

## Example Inputs

Expression example:

```text
EXPR: (2 + 3) * 4
```

Command example:

```text
CMD: READ notes.txt
```

Script example:

```text
SCRIPT:
WRITE test.txt Hello sandbox!
READ test.txt
EVAL 5 * 7
```

## Notes

This sandbox is a model of a secure execution environment. It is intentionally restrictive to reduce risk from untrusted input.

The program demonstrates:

- controlled input classification
- safe expression evaluation
- internal command allowlisting
- path and file access confinement
- execution time and resource limit handling
- explicit rejection of unsafe or prohibited behavior
