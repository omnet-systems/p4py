"""Check the design snapshot without importing any example."""
import ast
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def require(condition, context):
    if not condition:
        raise ValueError(str(context))


def main():
    docs = [*ROOT.glob("*.md"), *ROOT.glob("docs/*.md"), ROOT / "examples/README.md"]
    for doc in docs:
        body = doc.read_text(encoding="utf-8")
        for target in re.findall(r"\]\(([^)]+)\)", re.sub(r"```.*?```|`[^`]*`", "", body, flags=re.S)):
            if not target.startswith("https://"):
                require((doc.parent / target).is_file(), (doc, target))
        for block in re.findall(r"```json\n(.*?)```", body, re.S):
            json.loads(block)

    programs = {p.stem: p for p in (ROOT / "examples").glob("*.py")}
    require(len(programs) >= 10, "Missing examples")
    guard = ast.parse('__name__ == "__main__"', mode="eval").body
    for path in programs.values():
        tree = ast.parse(path.read_text(), filename=path.name, feature_version=(3, 11))
        compile(tree, path.name, "exec")
        last = tree.body[-1]
        require(isinstance(last, ast.If) and ast.dump(last.test) == ast.dump(guard), path)
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Name) and n.func.id == "run"]
        require(len(calls) == 1 and len(last.body) == 1, path)
        require(isinstance(last.body[0], ast.Expr) and last.body[0].value is calls[0], path)
        require(len(calls[0].args) == 1 and isinstance(calls[0].args[0], ast.Name), path)
        names = {n.name for n in tree.body if isinstance(n, ast.FunctionDef)}
        require(calls[0].args[0].id in names, path)

    vectors = json.loads((ROOT / "tests/vectors.json").read_text())
    require(len(vectors) >= 5, "Missing vectors")
    for row in vectors:
        require(row["program"] in programs and isinstance(row["entries"], dict), row)
        require(isinstance(row["ingress"], int), row)
        bytes.fromhex(row["frame_hex"])
        out = row["expected"]
        require(out["decision"] in ("send", "drop"), row)
        if out["decision"] == "send":
            require(isinstance(out["port"], int), row)
            require(len(bytes.fromhex(out["frame_hex"])) >= 14, row)
        else:
            require(out["port"] is None and out["frame_hex"] is None, row)
    print(f"Checked {len(docs)} documents, {len(programs)} examples and {len(vectors)} vectors")


if __name__ == "__main__":
    main()
