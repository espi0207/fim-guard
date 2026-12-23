"""Webshells de las que se ven de verdad, código normal que se les parece y archivos hechos para atascar el escaneo."""

import time

import pytest

from fimguard.content import WEBSHELL, markers


def found(code: str, name: str = "x.php") -> set[str]:
    return set(markers(code.encode(), name))


@pytest.mark.parametrize(
    "code",
    [
        "<?php system('id; '.$_GET['c']);",
        '<?php system("$_GET[c]");',
        "<?php system(\"ls {$_GET['c']}\");",
        "<?php system(trim($_REQUEST['c']));",
        "<?php system(base64_decode($_GET['c']));",
        "<?php system(implode($_GET));",
        "<?php system($_GET['c'] . intval(1));",
        "<?php eval('?>'.$_POST['c']);",
        "<?php eval('return '.$_POST['c'].';');",
        "<?php eval(stream_get_contents(fopen('php://input','r')));",
        "<?php system(filter_input(INPUT_GET,'c'));",
        "<?php system(getallheaders()['x']);",
        "<?php system($GLOBALS['_GET']['c']);",
        "<?php system(//x\n$_GET[0]);",
        "<?php system(#x\n$_GET[0]);",
    ],
)
def test_la_peticion_llega_a_la_terminal(code):
    assert "ejecuta-peticion" in found(code)


@pytest.mark.parametrize(
    "code",
    [
        "<?php $a=$_GET['c'];$b=$a;system($b);",
        "<?php foreach($_GET as $c)system($c);",
        "<?php foreach($_POST as $k => $v) { eval($v); }",
        "<?php $c=$_SERVER['HTTP_X'];system($c);",
        "<?php $c=file_get_contents('php://input');eval($c);",
        "<?php extract($_GET);system($c);",
        "<?php parse_str($_SERVER['QUERY_STRING']);system($c);",
    ],
)
def test_la_peticion_llega_dando_un_rodeo(code):
    assert "ejecuta-variable" in found(code)


@pytest.mark.parametrize(
    "code",
    [
        "<?php $f='system';$f($_GET[0]);",
        "<?php $f=$_GET['f'];$f('id');",
        "<?php ('sys'.'tem')($_GET[0]);",
        '<?php "system"($_GET[0]);',
    ],
)
def test_la_funcion_va_en_una_variable(code):
    assert "funcion-variable" in found(code)


@pytest.mark.parametrize(
    "code",
    [
        "<?php array_map('system',$_GET);",
        "<?php array_filter($_GET,'system');",
        "<?php usort($_GET,'system');",
        "<?php (new ReflectionFunction($_GET['f']))->invoke($_GET['c']);",
    ],
)
def test_la_llama_otra_funcion(code):
    assert "llamada-indirecta" in found(code)


def test_carga_codigo_que_no_esta_en_un_archivo():
    assert "incluye-peticion" in found("<?php include 'data://text/plain,'.$_GET['c'];")


def test_deja_escribir_cualquier_archivo():
    assert "escribe-peticion" in found("<?php file_put_contents($_GET['f'],$_POST['c']);")


@pytest.mark.parametrize(
    "code",
    [
        "<?php system('ls -l'); echo $_GET['x'];",
        "<?php system('ping '.escapeshellarg($_GET['ip']));",
        "<?php exec('convert -size '.intval($_GET['w']).' a.png');",
        "<?php $n=(int)$_GET['n']; exec('seq '.$n);",
        "<?php $a = in_array($_GET['a'], $list) ? $_GET['a'] : 'x'; exec($a);",
        "<?php $db->exec('DELETE FROM t WHERE id='.$_GET['id']);",
        "<?php curl_exec($_GET['x']);",
        "<?php\n/**\n * @param string $db (optional) la base\n */\n$db = $_POST['db']; echo htmlspecialchars($db);",
        "<?php $q = $_GET['q']; echo htmlspecialchars($q); system('uptime');",
        "<?php parse_str($_SERVER['QUERY_STRING'], $out); system('uptime ' . $x);",
        "<?php $ctl = $_GET['c']; $obj->$ctl();",
        "<?php assert(isset($_POST['x']));",
        "<?php array_filter(['exec', 'system'], 'function_exists');",
        "<?php file_put_contents('visitas.txt', $_POST['nombre']);",
        "<?php function exec($a) { return $_GET[$a]; }",
        "<?php // system($_GET['c']) era la puerta de atrás\n$x = 1; $url = 'http://a/b';",
    ],
)
def test_codigo_normal(code):
    # lo que va detrás de // se mira igual que siempre: por si no fuera un comentario
    assert found(code) - ({"ejecuta-peticion"} if "//" in code[:9] else set()) == set()


@pytest.mark.parametrize(
    "config",
    [
        "AddType application/x-httpd-php \\\n .jpg",
        "Options \\\n +ExecCGI",
        "AddType application/x-httpd-php .txt .jpg",
    ],
)
def test_htaccess_partido_en_dos_lineas(config):
    assert found(config, ".htaccess") == {"config-ejecuta"}


@pytest.mark.parametrize(
    "piece",
    ["/* ", "/*a", "// ", "#", "eval(", "system(intval($_get[0]", "exec($", "$a=$_get;", "$a=$b;", "array_map(",
     "foreach($_get as $a)", "eval('", "eval(intval(", "preg_replace('/a", "`a ", "'(", "file_put_contents(",
     "$_get[", " ", "extract("],
)  # fmt: skip
def test_ningun_php_lo_atasca(piece):
    """Bastaba con subir un PHP lleno de «/* » para que el escaneo no acabara nunca."""
    start = time.perf_counter()
    markers((piece * (1_000_000 // len(piece))).encode(), "x.php")
    assert time.perf_counter() - start < 20


@pytest.mark.parametrize(
    "piece", ["options ", "addtype php ", "addtype php a", "addtype phpphp", "sethandler a", "\\\n"]
)
def test_ningun_htaccess_lo_atasca(piece):
    start = time.perf_counter()
    markers((piece * (1_000_000 // len(piece))).encode(), ".htaccess")
    assert time.perf_counter() - start < 20


def test_las_marcas_nuevas_cuentan_como_webshell():
    assert "escribe-peticion" in WEBSHELL
