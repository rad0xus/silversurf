from pathlib import Path

from core.instructions import InstructionCategory, InstructionManager


ROOT = Path(__file__).resolve().parents[1]


def test_real_global_and_module_instructions_load():
    manager = InstructionManager(
        instructions_directory=ROOT / "instructions",
        modules_directory=ROOT / "modules",
        strict=True,
    )

    ids = {item.instruction_id for item in manager.get_all()}
    assert "disclaimer" in ids
    assert "startup" in ids
    assert "scope" in ids
    assert "instructions" in ids
    assert "manual_testing" in ids
    assert "web_vulnerabilities_authentication" in ids
    assert "web_vulnerabilities_graphql" in ids


def test_reload_replaces_entries():
    manager = InstructionManager(ROOT / "instructions", ROOT / "modules", strict=True)
    first = manager.get_all()
    reloaded = manager.load()
    assert tuple(first) == tuple(reloaded)
    assert manager.get_by_category(InstructionCategory.MODULE)
