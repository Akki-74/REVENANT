"""Projection checks that do not open any held-out diary."""

from revenant.datasets import westminster as study


def test_reserved_exports_are_new_and_include_three_roles_each():
    seen = set()
    for group in (study.PINS, study.HOLDOUT_PINS, study.PAIRED_PINS):
        for session in group.values():
            assert set(session) == {"security", "prefetch", "logger"}
            for source in session.values():
                assert not seen.intersection(source.values())
                seen.update(source.values())
    assert tuple(study.PAIRED_PINS) == study.PAIRED == ("s1", "s3", "s5")


def test_installer_projection_does_not_include_installed_app_or_unrelated_setup():
    raw = ("RunTime,ExecutableName\n"
           "2026-08-16 11:00:01,C:\\Downloads\\npp.8.5.Installer.x64.exe\n"
           "2026-08-16 11:00:02,reader_en_example_install.ex\n"
           "2026-08-16 11:00:03,setup.exe\n"
           "2026-08-16 11:00:04,notepad++.exe\n").encode()
    rows = study._prefetch(raw, study.APPS["s1"], "2026-08-16", paired=True)
    assert [r["object"] for r in rows] == ["notepad++ installer", "reader installer"]
    assert rows[0]["details"]["image"] == "npp.8.5.installer.x64.exe"
    assert "Downloads" not in str(rows)
    assert study._prefetch(raw, study.APPS["s3"], "2026-08-16", paired=True) == []
