import io
import stat
import zipfile

import pytest

from codeguard.archive import (ArchiveError, MAX_ARCHIVE_BYTES, MAX_ENTRIES, MAX_FILE_CHARS, read_py_upload, read_zip, safe_member_name,
                               safe_upload_name)


def make_zip(entries, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as zf:
        for name, content in entries:
            info = name if isinstance(name, zipfile.ZipInfo) else zipfile.ZipInfo(name)
            info.compress_type = compression
            zf.writestr(info, content)
    return buf.getvalue()


def test_valid_project_zip():
    data = make_zip([("proj/a.py", "x = 1\n"), ("proj/pkg/b.py", "y = 2\n"), ("proj/README.md", "# hi"), ("proj/data.bin", b"\x00\x01")])
    contents = read_zip(data)
    assert set(contents.sources) == {"proj/a.py", "proj/pkg/b.py"} and contents.ignored == 2


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py", "/etc/passwd.py", "C:/x/evil.py", "..\\evil.py", "a\\..\\..\\evil.py"])
def test_path_traversal_and_absolute_entries_are_rejected(name):
    with pytest.raises(ArchiveError):
        read_zip(make_zip([(name, "x = 1\n")]))


def test_symlink_entries_are_rejected():
    info = zipfile.ZipInfo("link.py")
    info.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(ArchiveError, match="symbolic link"):
        read_zip(make_zip([(info, "/etc/passwd")]))


def test_duplicate_entries_are_rejected():
    data = make_zip([("a.py", "x=1\n"), ("A.py", "x=2\n")])
    with pytest.raises(ArchiveError, match="duplicate"):
        read_zip(data)


def test_not_a_zip_and_oversized_archive():
    with pytest.raises(ArchiveError, match="not a valid ZIP"):
        read_zip(b"this is not a zip")
    with pytest.raises(ArchiveError, match="too large"):
        read_zip(b"0" * (MAX_ARCHIVE_BYTES + 1))


def test_too_many_entries():
    data = make_zip([(f"f{i}.txt", "") for i in range(MAX_ENTRIES + 1)], zipfile.ZIP_STORED)
    with pytest.raises(ArchiveError, match="too many"):
        read_zip(data)


def test_zip_bomb_by_declared_size_and_ratio():
    bomb = make_zip([("big.py", "0" * (25 * 1024 * 1024))])
    assert len(bomb) < MAX_ARCHIVE_BYTES
    with pytest.raises(ArchiveError, match="bomb"):
        read_zip(bomb)
    ratio = make_zip([("big.txt", "0" * (3 * 1024 * 1024))])
    with pytest.raises(ArchiveError, match="compression ratio"):
        read_zip(ratio)


def test_oversized_python_file_is_skipped_not_fatal():
    data = make_zip([("big.py", "x = 1\n" * (MAX_FILE_CHARS // 3)), ("ok.py", "y = 2\n")])
    contents = read_zip(data)
    assert set(contents.sources) == {"ok.py"} and "larger than" in contents.skipped[0]["reason"]


def test_binary_python_file_and_bad_encoding():
    contents = read_zip(make_zip([("bin.py", b"\x00\x01\x02"), ("latin.py", "caf\xe9 = 1\n".encode("latin-1"))]))
    assert set(contents.sources) == {"latin.py"} and any(s["file"] == "bin.py" for s in contents.skipped)


def test_ignored_directories_are_not_scanned():
    contents = read_zip(make_zip([(".git/hooks/x.py", "x=1\n"), ("venv/lib/y.py", "y=1\n"), ("src/z.py", "z=1\n")]))
    assert set(contents.sources) == {"src/z.py"} and contents.ignored == 2


def test_extraction_never_touches_disk(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    read_zip(make_zip([("a.py", "x=1\n")]))
    assert list(tmp_path.iterdir()) == []


def test_zipped_code_is_not_executed(tmp_path):
    marker = tmp_path / "ran"
    read_zip(make_zip([("a.py", f"open({str(marker)!r}, 'w').write('x')\n")]))
    assert not marker.exists()


def test_member_name_validation_helpers():
    assert safe_member_name("a//b/./c.py") == "a/b/c.py"
    with pytest.raises(ArchiveError):
        safe_member_name("a\x00b.py")
    assert safe_upload_name("../../etc/pass wd?.py") == "pass wd_.py" and safe_upload_name("notes") == "notes.py"


def test_single_file_upload_validation():
    assert read_py_upload("dir/x.py", b"x = 1\n") == ("x.py", "x = 1\n")
    with pytest.raises(ArchiveError):
        read_py_upload("x.txt", b"x")
    with pytest.raises(ArchiveError, match="binary"):
        read_py_upload("x.py", b"\x00\x00")
    with pytest.raises(ArchiveError, match="too large"):
        read_py_upload("x.py", b"a" * (MAX_FILE_CHARS + 1))
    assert read_py_upload("x.py", b"\xef\xbb\xbfx = 1\n")[1] == "x = 1\n"
