from pathlib import Path
from types import SimpleNamespace

from app.context_builder import ContextBuilder

REPO = Path(__file__).parent / "fixture_repo"


def finding(**kw):
    base = dict(file="app.py", start_line=7, end_line=7, code_flows=[])
    base.update(kw)
    return SimpleNamespace(**base)


def test_layers_and_injection_flag():
    ctx = ContextBuilder(REPO, budget=50_000).build(finding())
    reasons = [c.reason for c in ctx.chunks]
    assert reasons[0] == "file containing the finding"
    assert any("caller of get_user()" in r for r in reasons), reasons
    assert ctx.injection_suspected  # helpers.py talks to an "AI reviewer"
    assert "7 |     cur.execute" in ctx.render()


def test_budget_respected():
    ctx = ContextBuilder(REPO, budget=60).build(finding())
    assert ctx.tokens <= 60 and ctx.truncated


def _repo(tmp_path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    return tmp_path


def test_large_file_sends_a_window(tmp_path):
    body = "".join(f"x{i} = {i}  # {'pad' * 40}\n" for i in range(5000))  # ~650 KB, over the 400 KB search limit
    repo = _repo(tmp_path, {"app/big.py": body})
    assert (repo / "app/big.py").stat().st_size > 400_000
    ctx = ContextBuilder(repo, budget=20_000).build(finding(file="app/big.py", start_line=2500, end_line=2500))
    assert not ctx.missing
    assert [c.reason for c in ctx.chunks][:2] == ["file header / imports", "finding location"]
    assert "2500 | x2499 = 2499" in ctx.render()


def test_scanner_paths_are_found_in_the_checkout(tmp_path):
    repo = _repo(tmp_path, {"backend/app/x.py": "a = 1\nb = 2\n"})
    for path in ("/builds/group/project/backend/app/x.py", "./backend/app/x.py", "app/x.py", r"backend\app\x.py"):
        ctx = ContextBuilder(repo, budget=5_000).build(finding(file=path, start_line=1, end_line=1))
        assert ctx.chunks and ctx.chunks[0].path == "backend/app/x.py", path
        assert ctx.found_as == "backend/app/x.py"
    plain = ContextBuilder(repo, budget=5_000).build(finding(file="backend/app/x.py", start_line=1, end_line=1))
    assert plain.chunks and not plain.found_as


def test_ambiguous_or_outside_paths_are_not_guessed(tmp_path):
    repo = _repo(tmp_path / "repo", {"one/app/x.py": "a = 1\n", "two/app/x.py": "b = 2\n", "lone.py": "c = 3\n"})
    (tmp_path / "secret.py").write_text("password = 1\n", encoding="utf-8")
    for path in ("app/x.py", "../secret.py", "/elsewhere/lone.py/../../secret.py", "x.py"):
        ctx = ContextBuilder(repo, budget=5_000).build(finding(file=path, start_line=1, end_line=1))
        assert not ctx.chunks, path
        assert "isn't in the checkout" in ctx.missing, (path, ctx.missing)


def test_empty_file_and_long_lines(tmp_path):
    repo = _repo(tmp_path, {"empty.py": "", "min.js": "var a=1;" * 6250 + "\n"})
    assert ContextBuilder(repo, budget=5_000).build(finding(file="empty.py", start_line=1)).missing == \
        "is empty at this commit"
    ctx = ContextBuilder(repo, budget=5_000).build(finding(file="min.js", start_line=1, end_line=1))
    assert ctx.chunks and "[line cut, 50,000 characters]" in ctx.render()
