"""
Regression tests for the fresh-clone self-test failure (see
docs/troubleshooting-log.md, issue T-01): the suite must not depend on
whether a model happens to be downloaded on the machine running it.
"""
import os

# conftest.py points FORTIS_DATA_DIR at a fresh temp dir before any import.
TEST_TMP_DIR = os.environ["FORTIS_DATA_DIR"]


def _under_tmp(path: str) -> bool:
    return os.path.realpath(path).startswith(os.path.realpath(TEST_TMP_DIR))


def test_models_dir_is_isolated_from_real_user_data():
    from core.config import settings

    assert _under_tmp(settings.models_dir), settings.models_dir


def test_all_data_paths_are_isolated_from_real_user_data():
    from core.config import settings

    for path in (
        settings.models_dir,
        settings.chroma_persist_dir,
        settings.upload_dir,
        settings.report_dir,
        settings.db_path,
    ):
        assert _under_tmp(path), path


def test_model_selection_state_file_is_isolated():
    """engine.model_manager computes _STATE_FILE (active_model.json) at import
    time. Tests that call set_selection() / POST /api/model/select used to
    write it into the real user models folder, pointing at a fake GGUF."""
    import engine.model_manager as model_manager

    assert _under_tmp(model_manager._STATE_FILE), model_manager._STATE_FILE


def test_default_backend_is_deterministic_loaded_model():
    import core.report_intent as ri

    assert ri.is_stub_backend() is False


def test_explicit_stub_backend_still_respected():
    import engine
    import core.report_intent as ri

    previous = engine.get_backend()
    engine.set_backend("stub")
    try:
        assert ri.is_stub_backend() is True
    finally:
        engine.set_backend(previous)
