"""Lo que hay dentro de los scripts web: el código típico de una webshell.

El ataque más habitual en una web no es subir un archivo nuevo (eso ya lo marca la
extensión), sino meter unas líneas en un PHP que ya estaba: el hash cambia igual que con
una actualización normal. Por eso, de los scripts que el servidor puede ejecutar (y de
los .htaccess y .user.ini, que deciden qué se ejecuta), se guarda en la línea base qué
marcas tiene, y se avisa cuando aparece una que antes no estaba.
"""

from __future__ import annotations

import re
from pathlib import PurePosixPath

# Extensiones que un servidor web puede ejecutar. Se miran todas las del nombre porque con
# algunas configuraciones de Apache "foto.php.jpg" se ejecuta como PHP.
WEB_SCRIPTS = {
    ".php", ".php3", ".php4", ".php5", ".php7", ".php8", ".phtml", ".phar", ".pht",
    ".jsp", ".jspx", ".jspf", ".jsw", ".jsv", ".cfm", ".cfml",
    # .asa, .cer y .cdx: IIS los ejecuta como ASP, y por eso se usan para saltarse filtros de subida
    ".asp", ".aspx", ".ashx", ".asmx", ".ascx", ".asa", ".cer", ".cdx", ".cgi", ".pl", ".shtml",
}  # fmt: skip
# Archivos de configuración que cambian lo que ejecuta el servidor.
SERVER_CONFIG = {".htaccess", ".user.ini", "php.ini"}
# Los scripts de verdad son mucho más pequeños. De uno mayor se miran los primeros y los últimos 2 MB
# y se dice que es raro: si no se mirara, bastaría con rellenarlo de espacios para esconder lo que lleva.
MAX_INSPECT = 2 * 1024 * 1024
TOO_BIG = "muy-grande"

_SHELL_FUNCS = r"(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)"
_REQUEST = r"\$_(?:get|post|request|cookie|server|files)"
# Todo lo que decide quien visita la web, aunque no venga de $_GET.
_SOURCE = re.compile(
    r"\$_(?:get|post|request|cookie|files)\b|\$_server\s*\[\s*['\"](?:http_|query_string|request_uri|path_info)|"
    r"\$globals\s*\[\s*['\"]_(?:get|post|request|cookie)|\bfilter_input\s*\(\s*input_(?:get|post|cookie)|"
    r"\b(?:getallheaders|apache_request_headers)\s*\(|php://input"
)
# Ni $db->exec, ni curl_exec, ni «function exec(». Sin assert: assert(isset($_POST['x'])) es código normal.
_SHELL_CALL = re.compile(
    r"(?<![\w>:$])(?<!function )(?:eval|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\("
)
_ASSIGN = re.compile(r"\$(\w{1,60})\s*=(?![=>])([^;]{0,200})")
_FOREACH = re.compile(r"\bforeach\s*\(([^;{]{0,120}?)\sas\s+([^;){]{1,120})\)")
_VARIABLE = re.compile(r"\$(\w{1,60})")
_VARIABLE_CALL = re.compile(r"(?<![>:$\w])(?<!new )\$(\w{1,60})\s*\(")
_SHELL_NAME = re.compile(r"\s*['\"]\\?" + _SHELL_FUNCS + r"['\"]\s*$")
_CALLBACK = re.compile(r"\b(?:call_user_func(?:_array)?|array_map|array_filter|array_walk|usort|uasort|uksort)\s*\(")
_QUOTED_SHELL_NAME = re.compile(r"['\"]\\?" + _SHELL_FUNCS + r"['\"]")
_WRITE_CALL = re.compile(r"(?<![\w>:$])file_put_contents\s*\(")
# extract($_GET) y parse_str(…) sin segundo argumento crean una variable por cada dato de la petición.
_SPILL = re.compile(r"\bextract\s*\(\s*\$_|\bparse_str\s*\(\s*\$_\w{3,8}(?:\s*\[[^\]]{0,40}\])?\s*\)")
# Lo que deja un dato inofensivo: se quita y se mira si queda otro. Con una lista de permitidos, se da por bueno.
_CLEANED = re.compile(
    r"(?:escapeshell(?:arg|cmd)|intval|count|strlen|isset|empty)\s*\((?:[^()]|\([^()]{0,100}\)){0,200}\)|"
    r"\(\s*int(?:eger)?\s*\)\s*\$\w+(?:\s*\[[^\]]{0,60}\])?"
)
_CHECKED = re.compile(r"\bin_array\b|\bctype_|\bfilter_validate|\bfilter_sanitize_number")
_LINE_COMMENT = re.compile(r"(?://|#)[^\n]*?(?=\?>|\n|$)")
_DELIMITER = re.compile(r"[()'\";]")
_MAX_ARGUMENTS = 400

# marca → (expresión regular sobre el texto en minúsculas, explicación)
MARKERS: dict[str, tuple[re.Pattern, str]] = {
    "eval-ofuscado": (
        re.compile(
            r"(?:eval|assert)\s*\(\s*@?\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|"
            r"rawurldecode|hex2bin|strrev)\s*\("
        ),
        "ejecuta código escondido (eval de base64, gzinflate o str_rot13)",
    ),
    "ejecuta-peticion": (
        re.compile(r"(?<![\w>:$])" + _SHELL_FUNCS + r"\s*\(\s*@?\s*(?:stripslashes\s*\(\s*)?" + _REQUEST),
        "ejecuta lo que llega en la petición (system($_GET[…]) o parecido)",
    ),
    "funcion-variable": (
        # y ("sys"."tem")($_GET[0]): una función escrita entre comillas
        re.compile(_REQUEST + r"\s*\[[^\]]{0,40}\]\s*\(|['\"]\s*\)?\s*\(\s*" + _REQUEST),
        "llama a la función que elija el visitante ($_REQUEST['f'](…))",
    ),
    "comillas-invertidas": (
        # <?=`$_GET[0]`?>: en PHP, lo que va entre comillas invertidas se ejecuta en la terminal
        re.compile(r"`[\w\s/.-]{0,30}\{?\s*" + _REQUEST + r"\b"),
        "ejecuta en la terminal lo que llega en la petición (comillas invertidas)",
    ),
    "llamada-indirecta": (
        # la función a la que se llama viene en la petición: call_user_func($_REQUEST['f'], ...)
        re.compile(
            r"(?:call_user_func(?:_array)?|array_map)\s*\(\s*"
            + _REQUEST
            + r"|(?:array_filter|array_walk|usort|uasort|uksort)\s*\([^,()]{1,60},\s*"
            + _REQUEST
            + r"|(?:create_function\s*\([^)]{0,60}|\breflectionfunction\s*\(\s*)"
            + _REQUEST
        ),
        "llama a la función que elija el visitante (call_user_func, array_map, create_function)",
    ),
    "incluye-peticion": (
        re.compile(
            r"(?:include|require)(?:_once)?\s*\(?\s*(?:" + _REQUEST + r"|['\"](?:data:|php://(?:input|filter)))"
        ),
        "carga como código el archivo que diga el visitante (include($_GET[…]))",
    ),
    "ejecuta-cuerpo": (
        re.compile(r"(?:eval|assert)\s*\(\s*@?\s*file_get_contents\s*\(\s*['\"]php://input"),
        "ejecuta como código lo que se le mande (eval de php://input)",
    ),
    "escribe-peticion": (
        re.compile(r"(?!)"),  # se busca en _flow_markers
        "deja escribir cualquier archivo con lo que mande el visitante (file_put_contents($_GET[…], $_POST[…]))",
    ),
    "asp-eval": (
        re.compile(r"(?:eval|execute)\s*\(?\s*request\s*[(.]"),
        "ejecuta lo que llega en la petición (eval request, en ASP)",
    ),
    "preg-e": (
        # el patrón entre comillas, su delimitador y unos modificadores que incluyen la e
        re.compile(r"preg_replace\s*\(\s*(['\"])([^a-z0-9\s\\])[^'\"\n]*\2[imsxuadj]*e[imsxuadj]*\1\s*,"),
        "preg_replace con /e, que ejecuta el resultado como código",
    ),
    "java-exec": (
        re.compile(r"runtime\s*\.\s*getruntime\s*\(\s*\)\s*\.\s*exec\s*\("),
        "ejecuta órdenes del sistema desde Java (Runtime.exec)",
    ),
    "dotnet-exec": (
        re.compile(r"process\s*\.\s*start\s*\(|processstartinfo"),
        "ejecuta órdenes del sistema desde .NET (Process.Start)",
    ),
    "blob-ofuscado": (
        re.compile(r"(?:base64_decode|gzinflate|str_rot13)\s*\(\s*['\"][a-z0-9+/=\\\s]{400,}"),
        "lleva un bloque largo de código ofuscado",
    ),
    "config-ejecuta": (
        # que imágenes o texto se ejecuten como PHP, o un PHP que se carga antes de cada página
        re.compile(
            r"sethandler\s+\S{0,200}php|auto_(?:prepend|append)_file(?:[ \t]*=[ \t]*|[ \t]+)[\"']?[^\s\"';=]|"
            # CGI donde no lo había, o volver a encender PHP en una carpeta donde estaba apagado
            r"addhandler\s+cgi-script|php_(?:admin_)?flag\s+engine\s+(?:on|1)\b"
        ),
        "hace que imágenes o texto se ejecuten como PHP, o carga un PHP antes de cada página",
    ),
}
WEBSHELL = {"eval-ofuscado", "ejecuta-peticion", "funcion-variable", "preg-e", "java-exec", "dotnet-exec",
            "blob-ofuscado", "comillas-invertidas", "llamada-indirecta", "incluye-peticion", "ejecuta-cuerpo",
            "asp-eval", "escribe-peticion"}  # fmt: skip
# Dos partes de la misma línea, por separado: con «[^\n]*» en medio, una línea larguísima no acababa.
_CONFIG_PAIRS = (
    (
        re.compile(r"(?:addtype|addhandler)\s+\S{0,200}php\S{0,200}\s"),
        re.compile(r"\.(?:jpe?g|png|gif|ico|txt|svg|webp|bmp|css|js)\b"),
    ),
    (re.compile(r"\boptions\s"), re.compile(r"\+execcgi")),
)


def _without_comments(text: str) -> str:
    """Sin /* … */. A mano y no con una expresión: un archivo lleno de «/*» sin cerrar no la dejaba acabar nunca."""
    parts, at = [], 0
    while (start := text.find("/*", at)) >= 0 and (end := text.find("*/", start + 2)) >= 0:
        parts.append(text[at:start])
        at = end + 2
    return "".join([*parts, text[at:]])


def _arguments(text: str, start: int) -> str:
    """Lo que hay entre el paréntesis que se abre justo antes de `start` y el suyo de cierre."""
    depth, at, limit = 1, start, start + _MAX_ARGUMENTS
    while found := _DELIMITER.search(text, at, limit):
        char, at = found[0], found.end()
        if char in "'\"":
            closing = text.find(char, at, limit)
            at = closing + 1 if closing >= 0 else at
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        if not depth or char == ";":
            return text[start : at - 1]
    return text[start:limit]


def _calls(text: str, function: re.Pattern):
    return (_arguments(text, m.end()) for m in function.finditer(text))


def _from_request(code: str) -> bool:
    """¿Lleva algo que decide quien visita la web, sin limpiar?"""
    if not _SOURCE.search(code):  # casi siempre es que no, y así no se mira dos veces
        return False
    return not _CHECKED.search(code) and bool(_SOURCE.search(_CLEANED.sub("", code)))


def _uses(code: str, names: set[str]) -> bool:
    return (
        not names.isdisjoint(_VARIABLE.findall(code))
        and not _CHECKED.search(code)
        and (not names.isdisjoint(_VARIABLE.findall(_CLEANED.sub("", code))))
    )


def _tainted(text: str) -> tuple[set[str], set[str]]:
    """Las variables con algo de la petición y las que llevan el nombre de una función que ejecuta."""
    tainted, functions, copies = set(), set(), []
    for name, value in _FOREACH.findall(text):
        if _from_request(name):
            tainted.update(_VARIABLE.findall(value))
    for name, value in _ASSIGN.findall(text):
        if _from_request(value):
            tainted.add(name)
        elif _SHELL_NAME.match(value):
            functions.add(name)
        elif copy := re.fullmatch(r"\s*&?\s*\$(\w{1,60})\s*", value):
            copies.append((name, copy[1]))  # $b = $a
    for _ in range(3):  # $b = $a; $c = $b; … escritas en cualquier orden
        tainted.update([name for name, origin in copies if origin in tainted])
    return tainted, functions


def _flow_markers(text: str) -> set[str]:
    """Lo que no se ve con una expresión suelta: de dónde sale lo que se ejecuta."""
    if not _SOURCE.search(text):
        return set()
    found = set()
    shell_calls = list(_calls(text, _SHELL_CALL))
    if any(map(_from_request, shell_calls)):
        found.add("ejecuta-peticion")
    if any(_QUOTED_SHELL_NAME.search(call) and _SOURCE.search(call) for call in _calls(text, _CALLBACK)):
        found.add("llamada-indirecta")
    for call in _calls(text, _WRITE_CALL):
        path, _, contents = call.partition(",")
        if re.match(r"\s*" + _REQUEST, path) and _SOURCE.search(contents):
            found.add("escribe-peticion")
            break
    tainted, functions = _tainted(text)
    # «@param string $db (optional)» es documentación, no una llamada
    called = {
        m[1]
        for m in _VARIABLE_CALL.finditer(text)
        if "@param" not in text[max(0, m.start() - 120) : m.start()].rpartition("\n")[2]
    }
    if called & (tainted | functions):
        found.add("funcion-variable")
    if tainted and any(_uses(call, tainted) for call in shell_calls):
        found.add("ejecuta-variable")
    elif _SPILL.search(text) and any("$" in _CLEANED.sub("", call) for call in shell_calls):
        found.add("ejecuta-variable")
    return found


def _runs_as_code(config: str) -> bool:
    r"""Línea a línea, y uniendo las que acaban en «\», que para Apache son una sola."""
    for line in re.sub(r"\\\r?\n", " ", config).splitlines():
        if MARKERS["config-ejecuta"][0].search(line):
            return True
        for first, then in _CONFIG_PAIRS:
            if (m := first.search(line)) and then.search(line, m.end() - 1):
                return True
    return False


def should_inspect(name: str) -> bool:
    name = PurePosixPath(name).name
    return name.lower() in SERVER_CONFIG or bool(WEB_SCRIPTS & {s.lower() for s in PurePosixPath(name).suffixes})


def markers(data: bytes, name: str = "") -> tuple[str, ...]:
    """Las marcas de un script (las de webshell) o de un .htaccess / .user.ini (las de configuración)."""
    text = data.decode("latin-1").lower()
    config = PurePosixPath(name).name.lower() in SERVER_CONFIG
    if config:
        return ("config-ejecuta",) if _runs_as_code(text) else ()
    # system/**/($_GET[0]) es una llamada normal para PHP. Se mira también el texto sin quitar nada,
    # porque un "/*" dentro de unas comillas no es un comentario y serviría para esconder lo de detrás.
    versions = [text]
    if "/*" in text:
        versions.append(_without_comments(text))
    versions.append(_LINE_COMMENT.sub("", versions[-1]))
    versions = list(dict.fromkeys(versions))  # sin comentarios son iguales
    found = {m for m in WEBSHELL for v in versions if MARKERS[m][0].search(v)}
    found.update(*map(_flow_markers, versions))
    return tuple(sorted(found))


def describe(marker: str) -> str:
    if marker == TOO_BIG:
        return f"script de más de {MAX_INSPECT // 2**20} MB: solo se han mirado el principio y el final"
    if marker == "ejecuta-variable":
        return "código típico de webshell: ejecuta una variable que llega en la petición ($c = $_GET[…]; system($c))"
    label = MARKERS[marker][1] if marker in MARKERS else marker
    if marker in WEBSHELL:
        return f"código típico de webshell: {label}"
    return f"configuración peligrosa del servidor web: {label}"


# Archivos del sistema donde un cambio merece mirarse aunque sea pequeño: así se queda un
# atacante (una cuenta, una clave SSH, una tarea programada) o se esconde (ld.so.preload).
SENSITIVE: list[tuple[re.Pattern, str]] = [
    (re.compile(r"(^|/)(passwd|shadow|group|gshadow)$"), "cuentas del sistema"),
    (re.compile(r"(^|/)sudoers$|(^|/)sudoers\.d/"), "quién puede usar sudo"),
    (re.compile(r"(^|/)\.ssh/authorized_keys2?$"), "claves SSH con las que se puede entrar"),
    (re.compile(r"(^|/)(crontab|anacrontab)$|(^|/)cron\.(d|hourly|daily|weekly|monthly)/.|(^|/)spool/cron/."),
     "tarea programada (una forma de quedarse en la máquina)"),
    (re.compile(r"(^|/)systemd/(system|user)/.+\.(service|timer|socket|path)$"), "servicio que arranca solo"),
    (re.compile(r"(^|/)ld\.so\.preload$"), "carga una librería en todos los programas (técnica de rootkits)"),
    (re.compile(r"(^|/)systemd/(system|user)-generators/."), "se ejecuta como root al arrancar"),
    (re.compile(r"(^|/)udev/rules\.d/."), "puede lanzar un programa al conectar un aparato (udev)"),
    (re.compile(r"(^|/)ld\.so\.conf$|(^|/)ld\.so\.conf\.d/."), "de dónde se cargan las librerías"),
    (re.compile(r"(^|/)modules-load\.d/.|(^|/)modprobe\.d/."), "módulos del núcleo que se cargan solos"),
    (re.compile(r"(^|/)networkmanager/dispatcher\.d/.", re.IGNORECASE), "se ejecuta como root al cambiar de red"),
    (re.compile(r"(^|/)update-motd\.d/."), "se ejecuta como root cuando alguien entra por SSH"),
    (re.compile(r"(^|/)apt\.conf\.d/."), "puede ejecutar órdenes cada vez que se usa apt"),
    (re.compile(r"(^|/)\.ssh/rc$|(^|/)ssh/sshrc$"), "se ejecuta al entrar por SSH"),
    (re.compile(r"(^|/)autostart/.+\.desktop$"), "programa que arranca al abrir el escritorio"),
    (re.compile(r"(^|/)\.git/hooks/(?!.*\.sample$)."), "se ejecuta al usar git en esa carpeta"),
    (re.compile(r"(^|/)(\.bashrc|\.bash_profile|\.bash_login|\.bash_logout|\.bash_aliases|\.profile|\.zshrc|\.zshenv|"
                r"\.zprofile|bash\.bashrc|profile|rc\.local)$|(^|/)profile\.d/."),
     "se ejecuta al abrir una sesión"),
    (re.compile(r"(^|/)ssh/sshd_config$|(^|/)sshd_config\.d/."), "configuración del servidor SSH"),
    (re.compile(r"(^|/)pam\.d/."), "cómo se comprueban las contraseñas (PAM)"),
]  # fmt: skip


def sensitive(path: str) -> str | None:
    for regex, label in SENSITIVE:
        if regex.search(path):
            return label
    return None
