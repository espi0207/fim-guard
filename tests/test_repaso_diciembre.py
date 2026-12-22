"""Repaso del 23 de diciembre: webshells en dos pasos o escondidas, y más sitios donde se queda un atacante."""

import pytest

from fimguard.content import MAX_INSPECT, describe, markers, sensitive
from fimguard.scanner import scan


@pytest.mark.parametrize(
    "code",
    [
        b"<?php $c = $_GET['c']; system($c);",
        b"<?php $c=isset($_POST['c'])?$_POST['c']:''; echo shell_exec($c . ' 2>&1');",
        b"<?php $x = base64_decode($_COOKIE['x']); eval($x);",
        b"<?php $c = trim($_REQUEST['c']); @passthru($c);",
    ],
)
def test_webshell_that_uses_a_variable(code):
    assert "ejecuta-variable" in markers(code, "a.php")


@pytest.mark.parametrize(
    "code",
    [
        b"<?php $id = (int) $_GET['id']; exec('ping ' . $id);",
        b"<?php $f = escapeshellarg($_GET['f']); system('ls ' . $f);",
        b"<?php $f = $_GET['f']; system('ls ' . escapeshellarg($f));",
        b"<?php $q = $_GET['q']; $db->exec($q);",  # un fallo de SQL, pero no una webshell
        b"<?php $u = $_GET['u']; curl_exec($ch); echo $u;",
        b"<?php if ($a == $_GET['a']) { system('uptime'); }",
    ],
)
def test_normal_code_is_not_a_webshell(code):
    assert "ejecuta-variable" not in markers(code, "a.php")


def test_comments_do_not_hide_the_call():
    assert "ejecuta-peticion" in markers(b"<?php system/*x*/(/**/$_GET[0]);", "a.php")


def test_a_fake_comment_does_not_hide_it_either():
    # el /* va dentro de un texto: PHP no lo toma por comentario
    assert "ejecuta-peticion" in markers(b"<?php $a='/*'; system($_GET[0]); $b='*/';", "a.php")


@pytest.mark.parametrize("where", ["start", "end"])
def test_padding_does_not_hide_a_webshell(tmp_path, where):
    shell, padding = b"<?php system($_GET[0]); ?>", b" " * (MAX_INSPECT * 3)
    (tmp_path / "a.php").write_bytes(shell + padding if where == "start" else padding + shell)
    found = scan(tmp_path).records["a.php"].markers
    assert "ejecuta-peticion" in found and "muy-grande" in found
    assert "MB" in describe("muy-grande")


@pytest.mark.parametrize(
    "path",
    [
        "etc/udev/rules.d/99-x.rules",
        "etc/ld.so.conf.d/x.conf",
        "etc/NetworkManager/dispatcher.d/x",
        "etc/update-motd.d/00-header",
        "etc/apt/apt.conf.d/99x",
        "home/ana/.config/autostart/x.desktop",
        "home/ana/.ssh/rc",
        "home/ana/.bash_logout",
        "srv/web/.git/hooks/post-merge",
        "etc/modules-load.d/x.conf",
        "usr/lib/systemd/system-generators/x",
    ],
)
def test_more_places_to_stay(path):
    assert sensitive(path)


def test_git_sample_hooks_do_nothing():
    assert sensitive(".git/hooks/pre-commit.sample") is None
